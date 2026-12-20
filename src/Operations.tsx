import { useEffect, useMemo, useState } from "react";

type Data = Record<string, any>;

const API = "http://127.0.0.1:3001/api";

const panel: React.CSSProperties = {
  background: "#171522",
  border: "1px solid #302b43",
  borderRadius: 12,
  padding: 18,
  minWidth: 0,
};

const muted: React.CSSProperties = {
  color: "#9691aa",
  fontSize: 12,
};

const inputStyle: React.CSSProperties = {
  background: "#100e19",
  border: "1px solid #39334e",
  borderRadius: 8,
  color: "#eeeaf8",
  padding: "10px 12px",
  outline: "none",
  minWidth: 180,
};

const th: React.CSSProperties = {
  textAlign: "left",
  padding: "12px 10px",
  color: "#9691aa",
  fontSize: 11,
  fontWeight: 600,
  borderBottom: "1px solid #302b43",
  whiteSpace: "nowrap",
};

const td: React.CSSProperties = {
  padding: "12px 10px",
  borderBottom: "1px solid #282438",
  fontSize: 12,
  whiteSpace: "nowrap",
};

function bytes(value: number) {
  if (!Number.isFinite(value)) return "—";
  if (value < 1024) return `${value.toFixed(0)} B`;
  if (value < 1024 ** 2) return `${(value / 1024).toFixed(1)} KB`;
  if (value < 1024 ** 3) return `${(value / 1024 ** 2).toFixed(1)} MB`;
  return `${(value / 1024 ** 3).toFixed(2)} GB`;
}

function rate(value: number) {
  return `${bytes(value)}/с`;
}

function stamp(value: string | null) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString("ru-RU");
}

function Stat({ label, value, detail }: { label: string; value: any; detail?: string }) {
  return (
    <div style={panel}>
      <div style={muted}>{label}</div>
      <div style={{ fontSize: 25, fontWeight: 700, marginTop: 9, color: "#f1edff" }}>{value ?? "—"}</div>
      {detail && <div style={{ ...muted, marginTop: 7 }}>{detail}</div>}
    </div>
  );
}

function SectionTitle({ title, subtitle }: { title: string; subtitle: string }) {
  return (
    <div style={{ marginBottom: 20 }}>
      <div style={{ fontSize: 23, fontWeight: 700, color: "#f2efff" }}>{title}</div>
      <div style={{ ...muted, marginTop: 5 }}>{subtitle}</div>
    </div>
  );
}

function Tag({ children, color = "#aaa1c7" }: { children: React.ReactNode; color?: string }) {
  return (
    <span style={{
      display: "inline-block", borderRadius: 6, padding: "4px 8px",
      background: `${color}18`, color, fontSize: 11, fontWeight: 600
    }}>{children}</span>
  );
}

function TableWrap({ children }: { children: React.ReactNode }) {
  return <div style={{ overflowX: "auto", width: "100%" }}>{children}</div>;
}

function Empty({ children }: { children: React.ReactNode }) {
  return <div style={{ ...panel, color: "#aaa4ba", textAlign: "center", padding: 30 }}>{children}</div>;
}

function isPrivateAddress(address: string) {
  const a = (address || "").toLowerCase();
  if (!a || a === "0.0.0.0" || a === "::" || a === "*" || a === "localhost" || a === "::1") return true;
  if (a.startsWith("127.") || a.startsWith("10.") || a.startsWith("192.168.") ||
      a.startsWith("169.254.") || a.startsWith("fc") || a.startsWith("fd") ||
      a.startsWith("fe80:")) return true;
  const parts = a.split(".").map(Number);
  if (parts.length === 4 && parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;
  if (a.startsWith("::ffff:")) return isPrivateAddress(a.slice(7));
  return false;
}

export default function Operations({ page }: { page: string }) {
  const [data, setData] = useState<Data | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [updated, setUpdated] = useState("");
  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState("all");
  const [sort, setSort] = useState("cpu");

  const endpoint = page === "Процессы" ? "processes"
    : page === "Сеть" ? "network"
    : page === "Система" ? "system" : "report";

  async function load() {
    try {
      const response = await fetch(`${API}/${endpoint}`);
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const result = await response.json();
      setData(result);
      setUpdated(new Date().toLocaleTimeString("ru-RU"));
      setError("");
    } catch (e: any) {
      setError(e?.message || "Не удалось получить данные API");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    setData(null);
    setLoading(true);
    setSearch("");
    setFilter("all");
    load();
    if (page === "Процессы" || page === "Сеть") {
      const timer = window.setInterval(load, 5000);
      return () => window.clearInterval(timer);
    }
  }, [page]);

  const processes = useMemo(() => {
    const list = Array.isArray(data?.list) ? [...data.list] : [];
    const q = search.toLowerCase();
    return list.filter((p: Data) =>
      `${p.name} ${p.pid} ${p.user}`.toLowerCase().includes(q)
    ).sort((a: Data, b: Data) => {
      if (sort === "memory") return Number(b.memory) - Number(a.memory);
      if (sort === "name") return String(a.name).localeCompare(String(b.name));
      if (sort === "pid") return Number(a.pid) - Number(b.pid);
      return Number(b.cpu) - Number(a.cpu);
    });
  }, [data, search, sort]);

  const connections = useMemo(() => {
    const all = Array.isArray(data?.connections) ? data.connections : [];
    const valid = all.filter((c: Data) => {
      const fields = [c.protocol, c.localAddress, c.peerAddress, c.state];
      return fields.every((v) => !String(v ?? "").includes("\uFFFD")) &&
        ["tcp", "udp"].includes(String(c.protocol || "").toLowerCase());
    });
    const q = search.toLowerCase();
    return valid.filter((c: Data) => {
      const state = String(c.state || "").toUpperCase();
      const external = state === "ESTABLISHED" && !isPrivateAddress(c.peerAddress);
      const matchesFilter = filter === "all" ||
        (filter === "listen" && state === "LISTEN") ||
        (filter === "active" && state === "ESTABLISHED") ||
        (filter === "external" && external);
      const matchesSearch = `${c.protocol} ${c.localAddress} ${c.localPort} ${c.peerAddress} ${c.peerPort} ${c.state}`.toLowerCase().includes(q);
      return matchesFilter && matchesSearch;
    });
  }, [data, search, filter]);

  if (loading && !data) {
    return <div style={panel}>Загрузка данных SENTINEL X...</div>;
  }

  if (error && !data) {
    return <div style={panel}>
      <div style={{ color: "#ff8c9a", fontWeight: 700 }}>Не удалось загрузить данные</div>
      <p style={muted}>{error}</p>
      <button style={inputStyle} onClick={load}>Повторить запрос</button>
    </div>;
  }

  if (page === "Процессы") {
    return <div style={{ color: "#eeeaf8" }}>
      <SectionTitle title="Мониторинг процессов" subtitle={`Локальные процессы Windows · обновление каждые 5 секунд · обновлено ${updated || "—"}`} />
      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit,minmax(145px,1fr))", gap: 12, marginBottom: 18 }}>
        <Stat label="Всего процессов" value={data?.total ?? processes.length} />
        <Stat label="Работают" value={data?.running ?? "—"} />
        <Stat label="Заблокировано" value={data?.blocked ?? 0} />
        <Stat label="В таблице" value={processes.length} detail="После применения поиска" />
      </div>
      <div style={{ ...panel, marginBottom: 14 }}>
        <div style={{ display: "flex", flexWrap: "wrap", gap: 10 }}>
          <input style={{ ...inputStyle, flex: 1 }} placeholder="Поиск по имени, PID или пользователю..." value={search} onChange={e => setSearch(e.target.value)} />
          <select style={inputStyle} value={sort} onChange={e => setSort(e.target.value)}>
            <option value="cpu">Сначала CPU</option>
            <option value="memory">Сначала память</option>
            <option value="name">По имени</option>
            <option value="pid">По PID</option>
          </select>
          <button style={inputStyle} onClick={load}>Обновить</button>
        </div>
      </div>
      <div style={panel}>
        <TableWrap>
          <table style={{ width: "100%", borderCollapse: "collapse", minWidth: 720 }}>
            <thead><tr>{["PID", "Процесс", "CPU", "Память", "Состояние", "Пользователь", "Оценка нагрузки"].map(x => <th style={th} key={x}>{x}</th>)}</tr></thead>
            <tbody>
              {processes.map((p: Data, i: number) => {
                const idle = Number(p.pid) === 0;
                const high = !idle && (Number(p.cpu) >= 25 || Number(p.memory) >= 10);
                return <tr key={`${p.pid}-${i}`}>
                  <td style={td}>{p.pid}</td>
                  <td style={{ ...td, fontWeight: 600 }}>{p.name || "—"}</td>
                  <td style={td}>{idle ? `${Number(p.cpu || 0).toFixed(1)}% · простой` : `${Number(p.cpu || 0).toFixed(1)}%`}</td>
                  <td style={td}>{Number(p.memory || 0).toFixed(1)}%</td>
                  <td style={td}><Tag color={p.state === "running" ? "#65d6a0" : "#aaa1c7"}>{idle ? "Системный простой" : p.state === "running" ? "Работает" : p.state === "sleeping" ? "Ожидание" : p.state || "Неизвестно"}</Tag></td>
                  <td style={td}>{p.user || "—"}</td>
                  <td style={td}>{idle ? <Tag>Системный показатель</Tag> : high ? <Tag color="#f0b65e">Высокая нагрузка</Tag> : <Tag color="#65d6a0">Обычная</Tag>}</td>
                </tr>;
              })}
            </tbody>
          </table>
        </TableWrap>
        {!processes.length && <div style={{ padding: 20, ...muted }}>Процессы не найдены.</div>}
      </div>
      <p style={muted}>Порог нагрузки — ориентир для наблюдения, а не признак вредоносной активности. PID 0 отражает время простоя процессора и не считается обычным процессом.</p>
    </div>;
  }

  if (page === "Сеть") {
    const interfaces = Array.isArray(data?.interfaces) ? data.interfaces : [];
    const stats = Array.isArray(data?.statistics) ? data.statistics : [];
    const rawConnections = Array.isArray(data?.connections) ? data.connections : [];
    const malformed = rawConnections.length - rawConnections.filter((c: Data) =>
      [c.protocol, c.localAddress, c.peerAddress, c.state].every((v) => !String(v ?? "").includes("\uFFFD")) &&
      ["tcp", "udp"].includes(String(c.protocol || "").toLowerCase())
    ).length;
    const active = rawConnections.filter((c: Data) => String(c.state).toUpperCase() === "ESTABLISHED").length;
    const listeners = rawConnections.filter((c: Data) => String(c.state).toUpperCase() === "LISTEN").length;
    const external = rawConnections.filter((c: Data) => String(c.state).toUpperCase() === "ESTABLISHED" && !isPrivateAddress(c.peerAddress)).length;

    return <div style={{ color: "#eeeaf8" }}>
      <SectionTitle title="Сетевая активность" subtitle={`Интерфейсы и соединения Windows · обновление каждые 5 секунд · ${updated || "—"}`} />
      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit,minmax(140px,1fr))", gap: 12, marginBottom: 18 }}>
        <Stat label="Интерфейсы" value={interfaces.length} />
        <Stat label="Соединения API" value={data?.connectionCount ?? rawConnections.length} />
        <Stat label="Активные" value={active} />
        <Stat label="Прослушивание" value={listeners} />
        <Stat label="Внешние активные" value={external} />
      </div>
      <SectionTitle title="Сетевые адаптеры" subtitle="Состояние интерфейсов и статистика передачи данных" />
      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit,minmax(240px,1fr))", gap: 12, marginBottom: 22 }}>
        {interfaces.map((iface: Data, i: number) => {
          const stat = stats.find((s: Data) => s.iface === iface.name);
          return <div style={panel} key={`${iface.name}-${i}`}>
            <div style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
              <strong>{iface.name}</strong>
              <Tag color={iface.state === "up" ? "#65d6a0" : "#aaa1c7"}>{iface.state || "—"}</Tag>
            </div>
            <div style={{ ...muted, marginTop: 8 }}>{iface.type || "Тип не определён"} · IPv4: {iface.ip4 || "—"}</div>
            <div style={{ ...muted, marginTop: 5, overflowWrap: "anywhere" }}>IPv6: {iface.ip6 || "—"}</div>
            <div style={{ ...muted, marginTop: 5 }}>MAC: {iface.mac || "—"}</div>
            <div style={{ borderTop: "1px solid #302b43", marginTop: 14, paddingTop: 12, display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
              <div><div style={muted}>Получение</div><strong>{rate(Number(stat?.rx_sec || 0))}</strong></div>
              <div><div style={muted}>Передача</div><strong>{rate(Number(stat?.tx_sec || 0))}</strong></div>
              <div><div style={muted}>Получено всего</div><span style={{ fontSize: 12 }}>{bytes(Number(stat?.rx_bytes || 0))}</span></div>
              <div><div style={muted}>Отправлено всего</div><span style={{ fontSize: 12 }}>{bytes(Number(stat?.tx_bytes || 0))}</span></div>
            </div>
            {stat && <div style={{ ...muted, marginTop: 10 }}>Ошибки RX/TX: {stat.rx_errors || 0}/{stat.tx_errors || 0} · Потери: {stat.rx_dropped || 0}/{stat.tx_dropped || 0}</div>}
          </div>;
        })}
        {!interfaces.length && <Empty>Сетевые интерфейсы не обнаружены.</Empty>}
      </div>
      <SectionTitle title="Сетевые соединения" subtitle="Локальные и удалённые адреса, порты и состояния" />
      <div style={{ ...panel, marginBottom: 12 }}>
        <div style={{ display: "flex", flexWrap: "wrap", gap: 10 }}>
          <input style={{ ...inputStyle, flex: 1 }} placeholder="Поиск по IP, порту или протоколу..." value={search} onChange={e => setSearch(e.target.value)} />
          <select style={inputStyle} value={filter} onChange={e => setFilter(e.target.value)}>
            <option value="all">Все соединения</option>
            <option value="listen">Прослушивание</option>
            <option value="active">Активные</option>
            <option value="external">Внешние активные</option>
          </select>
          <button style={inputStyle} onClick={load}>Обновить</button>
        </div>
      </div>
      <div style={panel}>
        <TableWrap>
          <table style={{ width: "100%", borderCollapse: "collapse", minWidth: 850 }}>
            <thead><tr>{["Протокол", "Локальный адрес", "Локальный порт", "Удалённый адрес", "Удалённый порт", "Состояние", "Процесс", "Тип"].map(x => <th style={th} key={x}>{x}</th>)}</tr></thead>
            <tbody>
              {connections.map((c: Data, i: number) => {
                const state = String(c.state || "").toUpperCase();
                const isExternal = state === "ESTABLISHED" && !isPrivateAddress(c.peerAddress);
                const allInterfaces = c.localAddress === "0.0.0.0" || c.localAddress === "::";
                return <tr key={i}>
                  <td style={td}>{String(c.protocol).toUpperCase()}</td>
                  <td style={td}>{c.localAddress || "—"}</td>
                  <td style={td}>{c.localPort || "—"}</td>
                  <td style={td}>{c.peerAddress || "—"}</td>
                  <td style={td}>{c.peerPort || "—"}</td>
                  <td style={td}><Tag color={state === "ESTABLISHED" ? "#65d6a0" : "#aaa1c7"}>{state || "—"}</Tag></td>
                  <td style={td}>{c.process || "—"}</td>
                  <td style={td}>{allInterfaces && state === "LISTEN" ? <Tag color="#f0b65e">Все IPv4-интерфейсы</Tag> : isExternal ? <Tag color="#70b9ef">Внешний адрес</Tag> : <Tag>Локальное</Tag>}</td>
                </tr>;
              })}
            </tbody>
          </table>
        </TableWrap>
        {!connections.length && <div style={{ padding: 20, ...muted }}>Нет соединений по выбранному фильтру.</div>}
      </div>
      {malformed > 0 && <p style={{ ...muted, color: "#e8b66c" }}>Не удалось декодировать записей: {malformed}. Они скрыты из таблицы. Ошибка кодировки сама по себе не означает угрозу.</p>}
      <p style={muted}>Процесс для соединения отображается только если его вернул API. Внешний адрес и прослушивание на всех интерфейсах — информационные признаки, а не вердикт о вредоносной активности.</p>
    </div>;
  }

  if (page === "Система") {
    const os = data?.operatingSystem || {};
    const cpu = data?.processor || {};
    const bios = data?.bios || {};
    const board = data?.motherboard || {};
    const cards = [
      ["Устройство", [
        ["Имя компьютера", data?.hostname], ["Пользователь", data?.user],
        ["Платформа сервера", data?.serverPlatform], ["Версия Node.js", data?.nodeVersion]
      ]],
      ["Операционная система", [
        ["ОС", os.distro], ["Версия", os.release], ["Сборка", os.build],
        ["Архитектура", os.arch], ["Ядро", os.kernel], ["Кодовое имя", os.codename]
      ]],
      ["Процессор", [
        ["Модель", cpu.brand], ["Производитель", cpu.manufacturer],
        ["Физические ядра", cpu.physicalCores], ["Логические ядра", cpu.cores],
        ["Частота", cpu.speed ? `${cpu.speed} ГГц` : "—"],
        ["Виртуализация CPU", cpu.virtualization ? "Поддерживается" : "Не указано"]
      ]],
      ["BIOS / UEFI", [
        ["Производитель", bios.vendor], ["Версия", bios.version],
        ["Дата выпуска", bios.releaseDate], ["UEFI", os.uefi ? "Да" : "Нет"]
      ]],
      ["Материнская плата", [
        ["Производитель", board.manufacturer], ["Модель", board.model],
        ["Версия", board.version], ["Слотов памяти", board.memSlots],
        ["Максимум памяти", board.memMax ? bytes(Number(board.memMax)) : "—"]
      ]],
      ["Возможности системы", [
        ["Гипервизор", os.hypervisor ? "Обнаружен" : "Не обнаружен"],
        ["Удалённая сессия", os.remoteSession ? "Активна" : "Не обнаружена"],
        ["Система активна", os.awake ? "Да" : "Нет"],
        ["Графическая подсистема", os.displayServer]
      ]]
    ];
    return <div style={{ color: "#eeeaf8" }}>
      <SectionTitle title="Сведения о системе" subtitle={`Информация об устройстве и оборудовании · ${updated || "—"}`} />
      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit,minmax(260px,1fr))", gap: 14 }}>
        {cards.map(([heading, rows]: any) => <div style={panel} key={heading}>
          <div style={{ fontWeight: 700, marginBottom: 14, color: "#c5b5ff" }}>{heading}</div>
          {rows.map(([label, value]: any) => <div key={label} style={{ display: "flex", justifyContent: "space-between", gap: 12, padding: "8px 0", borderBottom: "1px solid #282438" }}>
            <span style={muted}>{label}</span>
            <span style={{ fontSize: 12, textAlign: "right", overflowWrap: "anywhere" }}>{value ?? "—"}</span>
          </div>)}
        </div>)}
      </div>
      <div style={{ ...panel, marginTop: 14 }}>
        <div style={{ fontWeight: 700, marginBottom: 8 }}>Системные сведения</div>
        <div style={muted}>Последняя дата обновления Windows по данным API: {stamp(os.lastUpdate)}</div>
        <div style={{ ...muted, marginTop: 6 }}>Дата установки ОС: {stamp(os.installDate)}</div>
        <div style={{ ...muted, marginTop: 6 }}>Аппаратное ускорение: {Array.isArray(os.hwAcceleration) ? os.hwAcceleration.join(", ") : "—"}</div>
      </div>
      <p style={muted}>Сведения получены локально с компьютера через системный API SENTINEL X.</p>
    </div>;
  }

  if (page === "Отчёты") {
    const events = Array.isArray(data?.events) ? data.events : [];
    return <div style={{ color: "#eeeaf8" }}>
      <SectionTitle title="Отчёты мониторинга" subtitle="Сводка локального мониторинга SENTINEL X" />
      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit,minmax(160px,1fr))", gap: 12, marginBottom: 18 }}>
        <Stat label="События" value={data?.eventCount ?? events.length} />
        <Stat label="Режим" value={data?.mode || "—"} />
        <Stat label="Платформа" value={data?.platform || "SENTINEL X"} />
      </div>
      <div style={panel}>
        <div style={{ fontWeight: 700, marginBottom: 14 }}>Последний отчёт</div>
        <div style={{ ...muted, marginBottom: 18 }}>Сформирован: {stamp(data?.generatedAt)}</div>
        {events.length === 0 ? <div style={{ textAlign: "center", padding: "28px 10px" }}>
          <div style={{ fontSize: 30, marginBottom: 10 }}>✓</div>
          <div style={{ fontWeight: 700 }}>События пока не зарегистрированы</div>
          <div style={{ ...muted, marginTop: 8 }}>API не вернул записей событий. Это не является подтверждением отсутствия угроз.</div>
        </div> : <TableWrap>
          <table style={{ width: "100%", borderCollapse: "collapse", minWidth: 600 }}>
            <thead><tr>{["Время", "Тип", "Источник", "Описание"].map(x => <th style={th} key={x}>{x}</th>)}</tr></thead>
            <tbody>{events.map((event: Data, i: number) => <tr key={i}>
              <td style={td}>{stamp(event.timestamp || event.time || event.date)}</td>
              <td style={td}>{event.type || event.level || "—"}</td>
              <td style={td}>{event.source || event.provider || "—"}</td>
              <td style={{ ...td, whiteSpace: "normal" }}>{event.message || event.description || JSON.stringify(event)}</td>
            </tr>)}</tbody>
          </table>
        </TableWrap>}
      </div>
      <div style={{ ...panel, marginTop: 14 }}>
        <div style={{ fontWeight: 700, marginBottom: 8 }}>О статусе отчёта</div>
        <div style={muted}>Этот раздел отображает события, которые передаёт API. Сейчас доступна сводка локального мониторинга; автоматическое обнаружение угроз и полноценная SIEM-корреляция здесь не заявляются.</div>
      </div>
    </div>;
  }

  return <Empty>Раздел не найден.</Empty>;
}