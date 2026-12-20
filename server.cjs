const express = require("express");
const cors = require("cors");
const si = require("systeminformation");
const os = require("os");
const fs = require("fs");
const path = require("path");
const net = require("net");
const { execFile } = require("child_process");

const app = express();
const PORT = 3001;

app.use(cors({ origin: ["http://localhost:5173", "http://127.0.0.1:5173"] }));
app.use(express.json());

let previousNetwork = [];
let previousTime = Date.now();

const DATA_DIR = path.join(__dirname, "data");
const DATA_FILE = path.join(DATA_DIR, "security-data.json");

if (!fs.existsSync(DATA_DIR)) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}

let eventHistory = [];
let eventCounter = 0;
let indicators = [];

try {
  if (fs.existsSync(DATA_FILE)) {
    const saved = JSON.parse(fs.readFileSync(DATA_FILE, "utf8"));
    eventHistory = Array.isArray(saved.events) ? saved.events : [];
    indicators = Array.isArray(saved.indicators) ? saved.indicators : [];
    eventCounter = Number(saved.eventCounter) ||
      eventHistory.reduce((max, e) => {
        const n = Number(String(e.id || "").replace("EVT-", ""));
        return Math.max(max, Number.isFinite(n) ? n : 0);
      }, 0);
  }
} catch (error) {
  console.error("Не удалось загрузить локальную историю:", error.message);
}

function saveData() {
  try {
    fs.writeFileSync(DATA_FILE, JSON.stringify({
      savedAt: new Date().toISOString(),
      eventCounter,
      events: eventHistory,
      indicators
    }, null, 2), "utf8");
  } catch (error) {
    console.error("Ошибка сохранения локальной истории:", error.message);
  }
}

const startedAt = Date.now();

function addEvent(level, title, description) {
  const now = Date.now();
  const duplicate = eventHistory.find(
    e => e.title === title && now - e.timestamp < 60000
  );

  if (duplicate) return;

  eventHistory.unshift({
    id: `EVT-${++eventCounter}`,
    level,
    title,
    description,
    timestamp: now,
    time: new Date(now).toLocaleString("ru-RU"),
    status: "Активно"
  });

  eventHistory = eventHistory.slice(0, 200);
  saveData();
}

app.get("/api/health", (req, res) => {
  res.json({
    status: "online",
    service: "SENTINEL X",
    uptime: Math.floor((Date.now() - startedAt) / 1000),
    platform: process.platform,
    timestamp: new Date().toISOString()
  });
});

app.get("/api/metrics", async (req, res) => {
  try {
    const [
      load,
      memory,
      disks,
      network,
      osInfo,
      cpu,
      time
    ] = await Promise.all([
      si.currentLoad(),
      si.mem(),
      si.fsSize(),
      si.networkStats(),
      si.osInfo(),
      si.cpu(),
      si.time()
    ]);

    const now = Date.now();
    const elapsed = Math.max((now - previousTime) / 1000, 0.1);

    let incoming = 0;
    let outgoing = 0;

    if (previousNetwork.length) {
      for (const current of network) {
        const previous = previousNetwork.find(
          item => item.iface === current.iface
        );

        if (previous) {
          incoming += Math.max(0, current.rx_bytes - previous.rx_bytes);
          outgoing += Math.max(0, current.tx_bytes - previous.tx_bytes);
        }
      }
    }

    previousNetwork = network.map(item => ({
      iface: item.iface,
      rx_bytes: item.rx_bytes,
      tx_bytes: item.tx_bytes
    }));

    previousTime = now;

    const cpuUsage = Number(load.currentLoad.toFixed(1));
    const ramUsage = Number(
      ((memory.used / memory.total) * 100).toFixed(1)
    );

    const diskUsage = disks.length
      ? Number((
          disks.reduce((sum, disk) => sum + disk.used, 0) /
          disks.reduce((sum, disk) => sum + disk.size, 0) * 100
        ).toFixed(1))
      : 0;

    if (cpuUsage >= 90) {
      addEvent("critical", "Критическая нагрузка процессора",
        `Использование процессора: ${cpuUsage}%`);
    }

    if (ramUsage >= 90) {
      addEvent("critical", "Критическое использование памяти",
        `Использование оперативной памяти: ${ramUsage}%`);
    }

    if (diskUsage >= 90) {
      addEvent("warning", "Недостаточно свободного места",
        `Использование дисков: ${diskUsage}%`);
    }

    res.json({
      timestamp: new Date().toISOString(),
      system: {
        hostname: os.hostname(),
        platform: osInfo.platform,
        distro: osInfo.distro,
        release: osInfo.release,
        architecture: os.arch(),
        uptime: os.uptime(),
        manufacturer: cpu.manufacturer,
        processor: cpu.brand,
        cores: cpu.cores,
        logicalCores: cpu.logicalCores
      },
      cpu: {
        usage: cpuUsage,
        cores: cpu.cores,
        temperature: null
      },
      memory: {
        total: memory.total,
        used: memory.used,
        free: memory.available,
        usage: ramUsage
      },
      disks: disks.map(disk => ({
        filesystem: disk.fs,
        mount: disk.mount,
        size: disk.size,
        used: disk.used,
        available: disk.available,
        usage: disk.use
      })),
      network: network.map(item => ({
        interface: item.iface,
        received: item.rx_bytes,
        transmitted: item.tx_bytes,
        receiveSpeed: Math.round(
          Math.max(0, item.rx_bytes -
          (previousNetwork.find(p => p.iface === item.iface)?.rx_bytes ?? item.rx_bytes)) / elapsed
        )
      })),
      traffic: {
        incoming: Math.round(incoming / elapsed),
        outgoing: Math.round(outgoing / elapsed)
      },
      clock: {
        uptime: time.uptime,
        current: new Date().toISOString()
      }
    });
  } catch (error) {
    console.error("Ошибка сбора метрик:", error);
    res.status(500).json({ error: "Не удалось получить системные показатели" });
  }
});

app.get("/api/processes", async (req, res) => {
  try {
    const data = await si.processes();

    const processes = data.list
      .sort((a, b) => b.cpu - a.cpu)
      .slice(0, 100)
      .map(p => ({
        pid: p.pid,
        name: p.name,
        cpu: Number(p.cpu.toFixed(2)),
        memory: Number(p.mem.toFixed(2)),
        state: p.state,
        user: p.user || "Неизвестно"
      }));

    res.json({
      total: data.all,
      running: data.running,
      blocked: data.blocked,
      list: processes
    });
  } catch (error) {
    res.status(500).json({ error: "Ошибка получения процессов" });
  }
});

app.get("/api/network", async (req, res) => {
  try {
    const [interfaces, stats, connections] = await Promise.all([
      si.networkInterfaces(),
      si.networkStats(),
      si.networkConnections().catch(() => [])
    ]);

    res.json({
      interfaces: interfaces.map(i => ({
        name: i.iface,
        type: i.type,
        ip4: i.ip4,
        ip6: i.ip6,
        mac: i.mac,
        state: i.operstate,
        speed: i.speed
      })),
      statistics: stats,
      connections: connections.slice(0, 100).map(c => ({
        protocol: c.protocol,
        localAddress: c.localAddress,
        localPort: c.localPort,
        peerAddress: c.peerAddress,
        peerPort: c.peerPort,
        state: c.state,
        process: c.process
      })),
      connectionCount: connections.length
    });
  } catch (error) {
    res.status(500).json({ error: "Ошибка сетевого мониторинга" });
  }
});

app.get("/api/windows-events", (req, res) => {
  if (process.platform !== "win32") {
    return res.status(400).json({
      error: "Этот источник событий доступен только в Windows"
    });
  }

  const script = `
    [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
    $OutputEncoding = [Console]::OutputEncoding
    $ErrorActionPreference = 'SilentlyContinue'
    $logs = @('System', 'Application', 'Security')
    $result = @()

    foreach ($log in $logs) {
      try {
        $items = Get-WinEvent -FilterHashtable @{
          LogName = $log
          StartTime = (Get-Date).AddHours(-24)
        } -MaxEvents 30 -ErrorAction Stop

        foreach ($item in $items) {
          $message = [string]$item.Message
          if ($message.Length -gt 700) {
            $message = $message.Substring(0, 700) + '...'
          }

          $result += [PSCustomObject]@{
            log = $log
            id = $item.Id
            level = $item.LevelDisplayName
            provider = $item.ProviderName
            time = $item.TimeCreated.ToString('o')
            message = $message
          }
        }
      } catch {}
    }

    ConvertTo-Json -InputObject @($result) -Depth 4 -Compress
  `;

  execFile(
    "powershell.exe",
    ["-NoProfile", "-NonInteractive", "-Command", script],
    { windowsHide: true, maxBuffer: 5 * 1024 * 1024 },
    (error, stdout) => {
      if (error && !stdout.trim()) {
        return res.status(500).json({
          error: "Не удалось прочитать журналы Windows",
          details: error.message
        });
      }

      try {
        const parsed = JSON.parse(stdout.trim() || "[]");
        const events = Array.isArray(parsed) ? parsed : [parsed];

        res.json({
          source: "Windows Event Log",
          periodHours: 24,
          total: events.length,
          events
        });
      } catch (parseError) {
        res.status(500).json({
          error: "Ошибка обработки журнала Windows",
          details: parseError.message
        });
      }
    }
  );
});
app.get("/api/events", (req, res) => {
  res.json({
    total: eventHistory.length,
    events: eventHistory
  });
});

app.post("/api/events/:id/resolve", (req, res) => {
  const event = eventHistory.find(e => e.id === req.params.id);

  if (!event) {
    return res.status(404).json({ error: "Событие не найдено" });
  }

  event.status = "Закрыто";
  saveData();
  res.json({ success: true, event });
});


// Локальная база индикаторов компрометации.
// Записи пользователя не являются автоматически подтвержденными угрозами.
app.get("/api/threat-intel", (req, res) => {
  res.json({
    indicators,
    total: indicators.length,
    source: "Локальная база SENTINEL X",
    updatedAt: new Date().toISOString()
  });
});

app.post("/api/threat-intel", (req, res) => {
  const { value, type, severity, description } = req.body || {};

  const allowedTypes = ["IP Address", "Domain", "File Hash", "URL"];
  const allowedSeverities = ["Critical", "High", "Medium", "Low"];

  if (typeof value !== "string" || !value.trim() ||
      !allowedTypes.includes(type) ||
      !allowedSeverities.includes(severity)) {
    return res.status(400).json({ error: "Проверьте значение, тип и уровень индикатора." });
  }

  const normalized = value.trim().toLowerCase();

  if (normalized.length > 253) {
    return res.status(400).json({ error: "Слишком длинное значение индикатора." });
  }

  if (type === "IP Address" && !net.isIP(normalized)) {
    return res.status(400).json({ error: "Некорректный IP-адрес." });
  }

  if (type === "Domain" &&
      !/^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(\.([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))+$/.test(normalized)) {
    return res.status(400).json({ error: "Некорректное доменное имя." });
  }

  if (type === "File Hash" && !/^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$/.test(normalized)) {
    return res.status(400).json({ error: "Хеш должен быть MD5, SHA-1 или SHA-256." });
  }

  if (type === "URL") {
    try {
      const parsed = new URL(normalized);
      if (!["http:", "https:"].includes(parsed.protocol)) throw new Error();
    } catch {
      return res.status(400).json({ error: "Некорректный HTTP/HTTPS URL." });
    }
  }

  if (indicators.some(item => item.value.toLowerCase() === normalized &&
      item.type === type)) {
    return res.status(409).json({ error: "Такой индикатор уже зарегистрирован." });
  }

  const item = {
    id: `IOC-${Date.now()}-${Math.floor(Math.random() * 10000)}`,
    value: normalized,
    type,
    severity,
    source: "Manual Entry",
    country: "Не определена",
    status: "Monitoring",
    description: typeof description === "string" ? description.slice(0, 1000) : "",
    time: new Date().toISOString(),
    createdAt: new Date().toISOString()
  };

  indicators.unshift(item);
  indicators = indicators.slice(0, 1000);
  saveData();

  res.status(201).json({ success: true, indicator: item });
});

app.delete("/api/threat-intel/:id", (req, res) => {
  const before = indicators.length;
  indicators = indicators.filter(item => item.id !== req.params.id);

  if (indicators.length === before) {
    return res.status(404).json({ error: "Индикатор не найден." });
  }

  saveData();
  res.json({ success: true });
});

// Сверка только с IP-индикаторами из локальной базы.
// Это совпадение, требующее проверки, а не доказательство заражения.
app.get("/api/threat-intel/scan", async (req, res) => {
  try {
    const connections = await si.networkConnections().catch(() => []);
    const ipIndicators = indicators.filter(item => item.type === "IP Address");

    const matches = [];

    for (const connection of connections) {
      const peer = String(connection.peerAddress || "").toLowerCase();
      if (!peer || peer === "0.0.0.0" || peer === "::") continue;

      for (const indicator of ipIndicators) {
        if (peer === indicator.value) {
          matches.push({
            indicatorId: indicator.id,
            indicator: indicator.value,
            severity: indicator.severity,
            localAddress: connection.localAddress,
            localPort: connection.localPort,
            peerAddress: connection.peerAddress,
            peerPort: connection.peerPort,
            protocol: connection.protocol,
            state: connection.state,
            process: connection.process || "",
            assessment: "Совпадение с локальным IOC. Требуется проверка."
          });
        }
      }
    }

    res.json({
      scannedAt: new Date().toISOString(),
      connectionCount: connections.length,
      indicatorsChecked: ipIndicators.length,
      matchCount: matches.length,
      matches,
      note: "Проверяются точные совпадения IP. Домены и хеши не сверяются с сетевыми соединениями."
    });
  } catch (error) {
    res.status(500).json({ error: "Не удалось выполнить проверку соединений." });
  }
});

app.get("/api/system", async (req, res) => {
  try {
    const [info, cpu, bios, baseboard] = await Promise.all([
      si.osInfo(),
      si.cpu(),
      si.bios(),
      si.baseboard()
    ]);

    res.json({
      hostname: os.hostname(),
      user: os.userInfo().username,
      operatingSystem: info,
      processor: cpu,
      bios,
      motherboard: baseboard,
      nodeVersion: process.version,
      serverPlatform: process.platform
    });
  } catch (error) {
    res.status(500).json({ error: "Ошибка получения информации о системе" });
  }
});

app.get("/api/report", (req, res) => {
  res.json({
    generatedAt: new Date().toISOString(),
    platform: "SENTINEL X",
    mode: "Локальный мониторинг",
    events: eventHistory,
    eventCount: eventHistory.length
  });
});

app.listen(PORT, "127.0.0.1", () => {
  console.log("");
  console.log("======================================");
  console.log("       SENTINEL X MONITORING");
  console.log("======================================");
  console.log(`Сервер: http://127.0.0.1:${PORT}`);
  console.log("Статус: РАБОТАЕТ");
  console.log("Режим: СБОР РЕАЛЬНЫХ ДАННЫХ");
  console.log("======================================");
});

