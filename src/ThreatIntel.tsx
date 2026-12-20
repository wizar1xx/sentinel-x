import { useEffect, useMemo, useState } from 'react'
import {
  Activity, Search, ShieldAlert, Globe, Plus, Download,
  X, Crosshair, ChevronRight, AlertTriangle, Filter,
  Database, Clock, Trash2, ShieldCheck, RefreshCw
} from 'lucide-react'
import './ThreatIntel.css'

type Indicator = {
  id: string
  value: string
  type: string
  severity: string
  source: string
  country: string
  status: string
  description: string
  time: string
}

type Match = {
  indicatorId: string
  indicator: string
  severity: string
  localAddress: string
  localPort: string | number
  peerAddress: string
  peerPort: string | number
  protocol: string
  state: string
  process: string
  assessment: string
}

const API = 'http://127.0.0.1:3001/api'

function formatTime(value: string) {
  if (!value) return '—'
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString('ru-RU')
}

export default function ThreatIntel() {
  const [items, setItems] = useState<Indicator[]>([])
  const [matches, setMatches] = useState<Match[]>([])
  const [search, setSearch] = useState('')
  const [filter, setFilter] = useState('All')
  const [selected, setSelected] = useState<Indicator | null>(null)
  const [adding, setAdding] = useState(false)
  const [loading, setLoading] = useState(true)
  const [scanning, setScanning] = useState(false)
  const [error, setError] = useState('')
  const [scanInfo, setScanInfo] = useState('')
  const [form, setForm] = useState({
    value: '', type: 'IP Address', severity: 'High', description: ''
  })

  async function loadIndicators() {
    try {
      const response = await fetch(`${API}/threat-intel`)
      if (!response.ok) throw new Error('Сервер не вернул базу индикаторов.')
      const data = await response.json()
      setItems(Array.isArray(data.indicators) ? data.indicators : [])
      setError('')
    } catch {
      setError('Нет соединения с локальным сервером. Проверьте, запущен ли SENTINEL X backend.')
    } finally {
      setLoading(false)
    }
  }

  async function runScan() {
    setScanning(true)
    try {
      const response = await fetch(`${API}/threat-intel/scan`)
      if (!response.ok) throw new Error('Ошибка проверки сетевых соединений.')
      const data = await response.json()
      setMatches(Array.isArray(data.matches) ? data.matches : [])
      setScanInfo(
        `Проверено соединений: ${data.connectionCount}. IP-индикаторов: ${data.indicatorsChecked}. Время: ${formatTime(data.scannedAt)}`
      )
      setError('')
    } catch {
      setError('Не удалось проверить сетевые соединения. Убедитесь, что backend запущен.')
    } finally {
      setScanning(false)
    }
  }

  useEffect(() => {
    void loadIndicators()
  }, [])

  const filtered = useMemo(() => items.filter(item => {
    const text = `${item.id} ${item.value} ${item.type} ${item.source}`.toLowerCase()
    return text.includes(search.toLowerCase()) &&
      (filter === 'All' || item.severity === filter)
  }), [items, search, filter])

  const counts = {
    total: items.length,
    critical: items.filter(x => x.severity === 'Critical').length,
    high: items.filter(x => x.severity === 'High').length,
    active: items.filter(x => x.status !== 'Removed').length
  }

  async function addIndicator(e: React.FormEvent) {
    e.preventDefault()
    try {
      const response = await fetch(`${API}/threat-intel`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(form)
      })
      const data = await response.json()
      if (!response.ok) throw new Error(data.error || 'Не удалось добавить индикатор.')
      setItems(prev => [data.indicator, ...prev])
      setForm({ value: '', type: 'IP Address', severity: 'High', description: '' })
      setAdding(false)
      setError('')
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Ошибка добавления индикатора.')
    }
  }

  async function removeIndicator(item: Indicator) {
    try {
      const response = await fetch(`${API}/threat-intel/${encodeURIComponent(item.id)}`, {
        method: 'DELETE'
      })
      if (!response.ok) throw new Error('Не удалось удалить индикатор.')
      setItems(prev => prev.filter(x => x.id !== item.id))
      setSelected(null)
      setError('')
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Ошибка удаления.')
    }
  }

  function exportCSV() {
    const header = ['ID', 'Indicator', 'Type', 'Severity', 'Source', 'Status', 'Description']
    const rows = filtered.map(x => [
      x.id, x.value, x.type, x.severity, x.source, x.status, x.description
    ])
    const csv = [header, ...rows]
      .map(row => row.map(v => `"${String(v ?? '').replace(/"/g, '""')}"`).join(','))
      .join('\n')
    const blob = new Blob(['\uFEFF' + csv], { type: 'text/csv;charset=utf-8;' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = 'sentinel-x-threat-intelligence.csv'
    a.click()
    URL.revokeObjectURL(url)
  }

  return (
    <section className="ti-page">
      <div className="ti-heading">
        <div>
          <div className="ti-eyebrow"><span className="ti-live-dot" /> THREAT INTELLIGENCE / LOCAL IOC DATABASE</div>
          <h1>Threat Intelligence<span>.</span></h1>
          <p>Локальная база индикаторов и проверка сетевых соединений.</p>
        </div>
        <div className="ti-heading-actions">
          <button className="ti-btn secondary" onClick={exportCSV}><Download size={15} /> Export CSV</button>
          <button className="ti-btn secondary" onClick={() => { void loadIndicators(); void runScan() }} disabled={loading || scanning}>
            <RefreshCw size={15} /> Refresh
          </button>
          <button className="ti-btn primary" onClick={() => setAdding(true)}><Plus size={16} /> Add indicator</button>
        </div>
      </div>

      <div className="ti-banner">
        <div className="ti-banner-icon"><Crosshair size={23} /></div>
        <div>
          <strong>Local intelligence engine</strong>
          <p>Индикаторы хранятся локально. Совпадения требуют ручной проверки.</p>
        </div>
        <span className="ti-banner-status">LOCAL MODE</span>
      </div>

      {error && <div className="ti-banner"><div className="ti-banner-icon"><AlertTriangle size={22} /></div><div><strong>Внимание</strong><p>{error}</p></div></div>}

      <div className="ti-stats">
        <div className="ti-stat"><div className="ti-stat-top"><span>Total indicators</span><Database size={17} /></div><strong>{String(counts.total).padStart(2, '0')}</strong><small>Локальные IOC записи</small></div>
        <div className="ti-stat red"><div className="ti-stat-top"><span>Critical</span><ShieldAlert size={17} /></div><strong>{String(counts.critical).padStart(2, '0')}</strong><small>Уровень, заданный аналитиком</small></div>
        <div className="ti-stat orange"><div className="ti-stat-top"><span>High severity</span><AlertTriangle size={17} /></div><strong>{String(counts.high).padStart(2, '0')}</strong><small>Уровень, заданный аналитиком</small></div>
        <div className="ti-stat green"><div className="ti-stat-top"><span>Monitored</span><Activity size={17} /></div><strong>{String(counts.active).padStart(2, '0')}</strong><small>Сохранённые индикаторы</small></div>
      </div>

      <div className="ti-content">
        <div className="ti-section-head">
          <div><h2>Indicator database</h2><p>Индикаторы, добавленные вручную и сохранённые локально.</p></div>
          <span className="ti-record-count">{filtered.length} RECORDS FOUND</span>
        </div>

        <div className="ti-toolbar">
          <div className="ti-search"><Search size={17} /><input placeholder="Search IP, domain, hash or ID..." value={search} onChange={e => setSearch(e.target.value)} /></div>
          <div className="ti-filter"><Filter size={15} /><select value={filter} onChange={e => setFilter(e.target.value)}><option>All</option><option>Critical</option><option>High</option><option>Medium</option><option>Low</option></select></div>
        </div>

        <div className="ti-table-wrap">
          <table className="ti-table">
            <thead><tr><th>INDICATOR</th><th>TYPE</th><th>SEVERITY</th><th>SOURCE</th><th>STATUS</th><th>LAST SEEN</th><th /></tr></thead>
            <tbody>
              {filtered.map(item => (
                <tr key={item.id} onClick={() => setSelected(item)}>
                  <td><div className="ti-indicator">{item.value}</div><small>{item.id}</small></td>
                  <td>{item.type}</td>
                  <td><span className={`ti-severity ${item.severity.toLowerCase()}`}>{item.severity}</span></td>
                  <td>{item.source}</td>
                  <td><span className="ti-status"><i />{item.status}</span></td>
                  <td><span className="ti-time"><Clock size={12} />{formatTime(item.time)}</span></td>
                  <td><ChevronRight size={16} /></td>
                </tr>
              ))}
              {!loading && filtered.length === 0 && <tr><td colSpan={7} className="ti-empty">База пока пуста. Добавьте IOC для начала мониторинга.</td></tr>}
            </tbody>
          </table>
        </div>
      </div>

      <div className="ti-content">
        <div className="ti-section-head">
          <div><h2>Network correlation</h2><p>Точное сравнение IP подключений с вашей локальной базой IOC.</p></div>
          <button className="ti-btn primary" onClick={runScan} disabled={scanning}>
            <Crosshair size={15} /> {scanning ? 'Scanning...' : 'Run scan'}
          </button>
        </div>
        {scanInfo && <p>{scanInfo}</p>}
        <div className="ti-table-wrap">
          <table className="ti-table">
            <thead><tr><th>IOC</th><th>REMOTE ADDRESS</th><th>LOCAL ADDRESS</th><th>PROTOCOL</th><th>STATE</th><th>ASSESSMENT</th></tr></thead>
            <tbody>
              {matches.map((match, index) => (
                <tr key={`${match.indicatorId}-${index}`}>
                  <td>{match.indicator}</td>
                  <td>{match.peerAddress}:{match.peerPort}</td>
                  <td>{match.localAddress}:{match.localPort}</td>
                  <td>{match.protocol}</td>
                  <td>{match.state}</td>
                  <td>{match.assessment}</td>
                </tr>
              ))}
              {matches.length === 0 && <tr><td colSpan={6} className="ti-empty">Совпадений пока нет или проверка ещё не запускалась.</td></tr>}
            </tbody>
          </table>
        </div>
        <p>Проверяются только точные совпадения IP. Отсутствие совпадений не означает отсутствие угроз.</p>
      </div>

      <div className="ti-bottom-grid">
        <div className="ti-info-card"><div className="ti-card-icon purple"><Globe size={19} /></div><div><strong>Local IOC database</strong><p>Индикаторы сохраняются в data/security-data.json.</p></div><span className="ti-online">LOCAL</span></div>
        <div className="ti-info-card"><div className="ti-card-icon green"><ShieldCheck size={19} /></div><div><strong>IOC correlation engine</strong><p>Сверка IP-адресов без автоматических обвинительных вердиктов.</p></div><span className="ti-online">READY</span></div>
      </div>

      {selected && <div className="ti-modal-bg" onClick={() => setSelected(null)}><div className="ti-modal" onClick={e => e.stopPropagation()}>
        <div className="ti-modal-head"><div><span className="ti-eyebrow">INDICATOR DETAILS</span><h2>{selected.id}</h2></div><button onClick={() => setSelected(null)}><X size={19} /></button></div>
        <div className="ti-detail-value">{selected.value}</div>
        <div className="ti-detail-grid">
          <div><small>TYPE</small><strong>{selected.type}</strong></div>
          <div><small>SEVERITY</small><strong>{selected.severity}</strong></div>
          <div><small>SOURCE</small><strong>{selected.source}</strong></div>
          <div><small>COUNTRY</small><strong>{selected.country}</strong></div>
          <div><small>STATUS</small><strong>{selected.status}</strong></div>
          <div><small>CREATED</small><strong>{formatTime(selected.time)}</strong></div>
        </div>
        <div className="ti-description"><small>ANALYST DESCRIPTION</small><p>{selected.description || 'Дополнительное описание отсутствует.'}</p></div>
        <button className="ti-btn secondary ti-full" onClick={() => void removeIndicator(selected)}><Trash2 size={15} /> Remove indicator</button>
      </div></div>}

      {adding && <div className="ti-modal-bg" onClick={() => setAdding(false)}><form className="ti-modal" onSubmit={addIndicator} onClick={e => e.stopPropagation()}>
        <div className="ti-modal-head"><div><span className="ti-eyebrow">LOCAL INTELLIGENCE DATABASE</span><h2>New indicator</h2></div><button type="button" onClick={() => setAdding(false)}><X size={19} /></button></div>
        <label className="ti-label">Indicator value<input required value={form.value} onChange={e => setForm({ ...form, value: e.target.value })} placeholder="IP, domain, hash or URL" /></label>
        <div className="ti-form-grid">
          <label className="ti-label">Type<select value={form.type} onChange={e => setForm({ ...form, type: e.target.value })}><option>IP Address</option><option>Domain</option><option>File Hash</option><option>URL</option></select></label>
          <label className="ti-label">Severity<select value={form.severity} onChange={e => setForm({ ...form, severity: e.target.value })}><option>Critical</option><option>High</option><option>Medium</option><option>Low</option></select></label>
        </div>
        <label className="ti-label">Description<textarea value={form.description} onChange={e => setForm({ ...form, description: e.target.value })} placeholder="Источник индикатора и заметки аналитика..." /></label>
        <button className="ti-btn primary ti-full" type="submit"><Plus size={16} /> Register indicator</button>
      </form></div>}
    </section>
  )
}