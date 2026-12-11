//! 远端主机资源占用：CPU、内存、根分区磁盘。

use super::runner::{shell_quote, CommandError, Runner, SecurityError};

#[derive(Clone, Debug, Default, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CpuMetrics {
    pub cores: u32,
    pub usage_percent: f64,
    pub load1: f64,
    pub load5: f64,
    pub load15: f64,
}

#[derive(Clone, Debug, Default, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MemoryMetrics {
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub available_bytes: u64,
    pub percent: f64,
}

#[derive(Clone, Debug, Default, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskMetrics {
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub available_bytes: u64,
    pub percent: f64,
    pub mount: String,
}

#[derive(Clone, Debug, Default, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Metrics {
    pub cpu: CpuMetrics,
    pub memory: MemoryMetrics,
    pub disk: DiskMetrics,
    pub uptime_seconds: u64,
}

const SCRIPT: &str = r#"LC_ALL=C
cpu_line() { awk '/^cpu /{print $2" "$3" "$4" "$5" "$6" "$7" "$8; exit}' /proc/stat; }
A=$(cpu_line)
sleep 0.3
B=$(cpu_line)
echo "CPU=$A|$B"
echo "CORES=$(nproc 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null)"
awk '/^MemTotal:/{print "MEMTOTAL="$2} /^MemAvailable:/{print "MEMAVAIL="$2}' /proc/meminfo
echo "LOAD=$(cut -d' ' -f1-3 /proc/loadavg)"
echo "UPTIME=$(cut -d' ' -f1 /proc/uptime)"
df -Pk / 2>/dev/null | tail -n 1 | awk '{print "DISK="$2" "$3" "$4" "$5" "$6}'"#;

pub async fn collect_metrics<R: Runner + ?Sized>(r: &R) -> Result<Metrics, SecurityError> {
    let out = r
        .run(&format!("sh -c {}", shell_quote(SCRIPT)))
        .await
        .map_err(|err| {
            SecurityError::Command(
                CommandError::new("采集资源占用", err.output(), err.to_string())
                    .with_status(err.status().map(|s| s as i32)),
            )
        })?;

    let mut metrics = Metrics::default();
    let mut cpu_cores = 0u32;
    let mut load = [0f64; 3];
    for line in out.lines() {
        let Some((key, val)) = line.trim().split_once('=') else {
            continue;
        };
        match key {
            "CPU" => {
                if let Some((a, b)) = val.split_once('|') {
                    metrics.cpu.usage_percent = cpu_usage(a, b);
                }
            }
            "CORES" => cpu_cores = val.trim().parse().unwrap_or(0),
            "MEMTOTAL" => {
                metrics.memory.total_bytes = val.trim().parse::<u64>().unwrap_or(0) * 1024
            }
            "MEMAVAIL" => {
                metrics.memory.available_bytes = val.trim().parse::<u64>().unwrap_or(0) * 1024
            }
            "LOAD" => {
                for (slot, item) in load.iter_mut().zip(val.split_whitespace()) {
                    *slot = item.parse().unwrap_or(0.0);
                }
            }
            "UPTIME" => {
                metrics.uptime_seconds = val
                    .trim()
                    .parse::<f64>()
                    .map(|v| v.max(0.0) as u64)
                    .unwrap_or(0)
            }
            "DISK" => {
                let fields: Vec<&str> = val.split_whitespace().collect();
                if fields.len() >= 5 {
                    metrics.disk.total_bytes = fields[0].parse::<u64>().unwrap_or(0) * 1024;
                    metrics.disk.used_bytes = fields[1].parse::<u64>().unwrap_or(0) * 1024;
                    metrics.disk.available_bytes = fields[2].parse::<u64>().unwrap_or(0) * 1024;
                    metrics.disk.mount = fields[4..].join(" ");
                }
            }
            _ => {}
        }
    }

    metrics.cpu.cores = cpu_cores;
    metrics.cpu.load1 = load[0];
    metrics.cpu.load5 = load[1];
    metrics.cpu.load15 = load[2];

    if metrics.memory.total_bytes > 0 {
        metrics.memory.used_bytes = metrics.memory.total_bytes
            - metrics
                .memory
                .available_bytes
                .min(metrics.memory.total_bytes);
        metrics.memory.percent = percent(metrics.memory.used_bytes, metrics.memory.total_bytes);
    }
    if metrics.disk.total_bytes > 0 {
        metrics.disk.percent = percent(metrics.disk.used_bytes, metrics.disk.total_bytes);
    }
    Ok(metrics)
}

fn percent(used: u64, total: u64) -> f64 {
    if total == 0 {
        0.0
    } else {
        ((used as f64 / total as f64) * 1000.0).round() / 10.0
    }
}

/// 解析两次 `/proc/stat` 的 cpu 行；返回 0-100 的占用率。
fn cpu_usage(a: &str, b: &str) -> f64 {
    let parse = |line: &str| -> Option<(u64, u64)> {
        let values: Vec<u64> = line
            .split_whitespace()
            .map(|v| v.parse::<u64>().ok())
            .collect::<Option<Vec<_>>>()?;
        if values.len() < 7 {
            return None;
        }
        let total: u64 = values.iter().sum();
        let idle = values[3] + values[4];
        Some((total, idle))
    };
    let (Some((ta, ia)), Some((tb, ib))) = (parse(a), parse(b)) else {
        return 0.0;
    };
    if tb <= ta {
        return 0.0;
    }
    let total = (tb - ta) as f64;
    let idle = ib.saturating_sub(ia) as f64;
    (((total - idle) / total) * 1000.0)
        .round()
        .clamp(0.0, 1000.0)
        / 10.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_delta() {
        assert_eq!(
            cpu_usage("100 0 100 800 0 0 0", "200 0 200 1600 0 0 0"),
            20.0
        );
        assert_eq!(
            cpu_usage("100 0 100 800 0 0 0", "200 0 100 900 0 0 0"),
            50.0
        );
        assert_eq!(cpu_usage("bad", "bad"), 0.0);
    }

    #[test]
    fn percentages() {
        assert_eq!(percent(5, 10), 50.0);
        assert_eq!(percent(1, 0), 0.0);
    }
}
