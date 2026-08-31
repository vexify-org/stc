//! 自定义拥塞控制算法
//!
//! 不使用操作系统的 TCP 拥塞控制，而是自己实现一个轻量级的
//! 基于延迟梯度（BBR 简化版）的拥塞控制器

use std::time::{Duration, Instant};

/// 发送速率控制状态
pub struct CongestionController {
    /// 当前估计的瓶颈带宽 (bytes/sec)
    bw_est: f64,
    /// 当前估计的最小 RTT
    rtt_min: Duration,
    /// 上次测量时的 RTT
    rtt_last: Duration,
    /// 发送窗口大小 (bytes)
    cwnd: usize,
    /// 发送速率 (bytes/sec)
    pub send_rate: f64,
    /// 拥塞状态
    state: BbrState,
    /// 连续 RTT 增加计数（检测拥塞）
    rtt_increase_count: u32,
    /// 增长周期开始时间
    cycle_start: Instant,
    /// 初始 MTU
    mtu: usize,
    /// 已发送但未确认的字节数
    bytes_in_flight: usize,
}

#[derive(Clone, Debug, PartialEq)]
enum BbrState {
    /// 启动阶段：快速增长
    Startup,
    /// 排空阶段：测量最小 RTT
    Drain,
    /// 探测带宽：周期性增长
    ProbeBW,
    /// 探测 RTT：减少发送量测量 RTT
    ProbeRTT,
}

impl CongestionController {
    pub fn new(mtu: usize) -> Self {
        Self {
            bw_est: 1_000_000.0, // 初始估计 1MB/s
            rtt_min: Duration::from_millis(50),
            rtt_last: Duration::from_millis(100),
            cwnd: 10 * mtu, // 初始窗口 10 个包
            send_rate: 1_000_000.0,
            state: BbrState::Startup,
            rtt_increase_count: 0,
            cycle_start: Instant::now(),
            mtu,
            bytes_in_flight: 0,
        }
    }

    /// RTT 样本更新
    pub fn update_rtt(&mut self, measured_rtt: Duration) {
        if measured_rtt < self.rtt_min {
            self.rtt_min = measured_rtt;
        }

        // 检测 RTT 增加（拥塞信号）
        if measured_rtt > self.rtt_last + Duration::from_micros(100) {
            self.rtt_increase_count += 1;
        } else {
            self.rtt_increase_count = 0;
        }

        self.rtt_last = measured_rtt;

        match self.state {
            BbrState::Startup => {
                // 启动阶段：如果 RTT 持续增加，切换到 Drain
                if self.rtt_increase_count >= 3 {
                    self.transition(BbrState::Drain);
                } else {
                    // 指数增长
                    self.cwnd = (self.cwnd as f64 * 1.5) as usize;
                    self.send_rate *= 1.5;
                }
            }
            BbrState::Drain => {
                // 排空：减少到瓶颈带宽
                let drain_cwnd = self.bottleneck_cwnd();
                if self.cwnd <= drain_cwnd || self.bytes_in_flight == 0 {
                    self.transition(BbrState::ProbeBW);
                } else {
                    self.cwnd = (self.cwnd as f64 * 0.7) as usize;
                }
            }
            BbrState::ProbeBW => {
                // 周期性探测带宽
                if self.cycle_start.elapsed() > Duration::from_secs(2) {
                    self.cycle_start = Instant::now();
                    // 缓慢增长 25%
                    self.cwnd = ((self.cwnd as f64 * 1.25) as usize).max(4 * self.mtu);
                }
                if self.rtt_increase_count >= 2 {
                    self.cwnd = (self.cwnd as f64 * 0.75) as usize;
                    self.send_rate *= 0.75;
                    self.rtt_increase_count = 0;
                }
            }
            BbrState::ProbeRTT => {
                // 减少发送测量 RTT
                self.cwnd = 4 * self.mtu;
                if self.cycle_start.elapsed() > Duration::from_millis(200) {
                    self.transition(BbrState::ProbeBW);
                }
            }
        }
    }

    /// ACK 确认：更新在途字节数
    pub fn on_ack(&mut self, bytes_acked: usize) {
        if self.bytes_in_flight > bytes_acked {
            self.bytes_in_flight -= bytes_acked;
        } else {
            self.bytes_in_flight = 0;
        }

        // 更新带宽估计（bytes_acked / RTT 秒数，单位为 bytes/sec）
        if !self.rtt_last.is_zero() {
            let instant_bw = bytes_acked as f64 / self.rtt_last.as_secs_f64();
            self.bw_est = self.bw_est * 0.875 + instant_bw * 0.125; // EWMA
        }
    }

    /// 数据发送前检查
    pub fn can_send(&self) -> bool {
        self.bytes_in_flight < self.cwnd
    }

    /// 记录发送字节
    pub fn on_send(&mut self, bytes: usize) {
        self.bytes_in_flight += bytes;
    }

    /// 获取当前拥塞窗口
    pub fn cwnd(&self) -> usize {
        self.cwnd
    }

    /// 获取建议的发送间隔
    pub fn pacing_interval(&self) -> Duration {
        if self.send_rate <= 0.0 {
            return Duration::from_micros(100);
        }
        let packet_size = self.mtu as f64;
        Duration::from_secs_f64(packet_size / self.send_rate)
    }

    fn transition(&mut self, new_state: BbrState) {
        self.state = new_state;
        self.cycle_start = Instant::now();
        self.rtt_increase_count = 0;
    }

    fn bottleneck_cwnd(&self) -> usize {
        let bdp = (self.bw_est * self.rtt_min.as_secs_f64()).ceil() as usize;
        bdp.max(4 * self.mtu)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_congestion_startup_to_drain() {
        let mut cc = CongestionController::new(1400);
        assert_eq!(cc.state, BbrState::Startup);

        // 模拟 RTT 持续增加（每次递增以满足检测阈值）
        for i in 1..=3 {
            cc.update_rtt(Duration::from_millis(100 + i * 10));
        }
        assert_eq!(cc.state, BbrState::Drain);
    }
}
