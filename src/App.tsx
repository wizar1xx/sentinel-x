import { useEffect, useState } from 'react'
import {
  Shield, Cpu, MemoryStick, HardDrive, Activity,
  Server, Wifi, RefreshCw, AlertTriangle, CheckCircle,
  Clock, Monitor, Radar, Search, X, ChevronDown
} from 'lucide-react'
import ThreatIntel from './ThreatIntel'
import Operations from './Operations'
import './index.css'

const API = 'http://127.0.0.1:3001/api'

type Disk = {
  filesystem: string
  mount: string
  size: number
  used: number
  available: number
  usage: number
}

type Metrics = {
  timestamp: string
  system: {
    hostname: string
    platform: string
    distro: string
    release: string
    architecture: string
    uptime: number
    manufacturer: string
    processor: string
    cores: number
  }
  cpu: {
    usage: number
    cores: number
    temperature: number | null
  }
  memory: {
    total: number
    used: number
    free: number
    usage: number
  }
  disks: Disk[]
  network: {
    interface: string
    received: number
    transmitted: number
    receiveSpeed: number
  }[]
  traffic: {
    incoming: number
    outgoing: number
  }
}

const panel: React.CSSProperties = {
  background: '#171622',
  border: '1px solid #302d40',
  borderRadius: 12,
  padding: 22
}

const muted: React.CSSProperties = {
  color: '#9692a8',
  fontSize: 13
}

function bytes(value: number) {
  if (!Number.isFinite(value)) return '—'
  if (value < 1024) return `${value.toFixed(0)} Б`
  if (value < 1024 ** 2) return `${(value / 1024).toFixed(1)} КБ`
  if (value < 1024 ** 3) return `${(value / 1024 ** 2).toFixed(1)} МБ`
  return `${(value / 1024 ** 3).toFixed(2)} ГБ`
}

function duration(seconds: number) {
  const days = Math.floor(seconds / 86400)
  const hours = Math.floor((seconds % 86400) / 3600)
  const minutes = Math.floor((seconds % 3600) / 60)
  return `${days} дн. ${hours} ч. ${minutes} мин.`
}


// Типы и интерфейс журнала событий Windows
type WindowsEvent = {
  id: number
  log: string
  level: string
  provider: string
  message: string
  timeCreated?: string
  time?: string
  timestamp?: string
}

function WindowsEvents() {
  const [events, setEvents] = useState<WindowsEvent[]>([])
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [search, setSearch] = useState('')
  const [logFilter, setLogFilter] = useState('Все')
  const [riskFilter, setRiskFilter] = useState('Все')
  const [selected, setSelected] = useState<WindowsEvent | null>(null)
  const [updated, setUpdated] = useState('')

  async function loadEvents() {
    setLoading(true)
    try {
      const response = await fetch(`${API}/windows-events`)
      if (!response.ok) throw new Error(`Ошибка API: ${response.status}`)
      const data = await response.json()
      setEvents(Array.isArray(data.events) ? data.events : [])
      setError('')
      setUpdated(new Date().toLocaleTimeString('ru-RU'))
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Не удалось загрузить события')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    loadEvents()
    const timer = window.setInterval(loadEvents, 15000)
    return () => window.clearInterval(timer)
  }, [])

  const failedLogons = events.filter(e => Number(e.id) === 4625).length

  const riskFor = (event: WindowsEvent) => {
    const id = Number(event.id)
    const level = String(event.level ?? '').toLowerCase()

    if (level.includes('critical') || level.includes('крит')) {
      return { name: 'Критический', color: '#ff4444', score: 4, reason: 'Журнал Windows обозначил событие как критическое.' }
    }

    if (id === 1102) {
      return { name: 'Высокий', color: '#ff6868', score: 3, reason: 'Журнал аудита безопасности был очищен. Проверь, кто и зачем выполнил это действие.' }
    }

    if (id === 4732 || id === 4733) {
      return { name: 'Высокий', color: '#ff6868', score: 3, reason: 'Изменён состав привилегированной или локальной группы. Проверь учётную запись и причину изменения.' }
    }

    if (id === 4625) {
      return failedLogons >= 5
        ? { name: 'Высокий', color: '#ff6868', score: 3, reason: `Обнаружено ${failedLogons} неудачных входов в загруженных событиях. Проверь источник попыток и учётную запись.` }
        : { name: 'Средний', color: '#ffb454', score: 2, reason: 'Зафиксирована неудачная попытка входа. Одна такая запись сама по себе не доказывает атаку.' }
    }

    if (id === 4720 || id === 4726 || id === 4697 || id === 7045) {
      return { name: 'Средний', color: '#ffb454', score: 2, reason: 'Создана или изменена учётная запись либо установлена служба. Проверь, ожидаемо ли это действие.' }
    }

    if (level.includes('error') || level.includes('ошиб')) {
      return { name: 'Средний', color: '#ffb454', score: 2, reason: 'Windows зарегистрировала ошибку. Проверь источник и полное описание.' }
    }

    if (level.includes('warning') || level.includes('предуп')) {
      return { name: 'Низкий', color: '#e5c56b', score: 1, reason: 'Предупреждение Windows. Требует внимания, но не обязательно указывает на угрозу.' }
    }

    return { name: 'Низкий', color: '#49c9a5', score: 0, reason: 'Явных признаков угрозы по выбранным правилам не обнаружено.' }
  }

  const analyzed = events.map(event => ({ event, risk: riskFor(event) }))

  const criticalCount = analyzed.filter(x => x.risk.score === 4).length
  const highCount = analyzed.filter(x => x.risk.score === 3).length
  const mediumCount = analyzed.filter(x => x.risk.score === 2).length
  const suspiciousCount = analyzed.filter(x => x.risk.score >= 2).length

  const filtered = analyzed.filter(({ event, risk }) => {
    const text = `${event.id} ${event.log ?? ''} ${event.level ?? ''} ${event.provider ?? ''} ${event.message ?? ''}`.toLowerCase()
    const matchesSearch = text.includes(search.toLowerCase())
    const matchesLog = logFilter === 'Все' || event.log === logFilter
    const matchesRisk =
      riskFilter === 'Все' ||
      (riskFilter === 'Подозрительные' && risk.score >= 2) ||
      (riskFilter === 'Критические' && risk.score === 4) ||
      (riskFilter === 'Ошибки' && String(event.level ?? '').toLowerCase().includes('error'))
    return matchesSearch && matchesLog && matchesRisk
  })

  const panel: React.CSSProperties = {
    background: '#171622',
    border: '1px solid #302d40',
    borderRadius: 12,
    padding: 18
  }

  const buttonStyle = (active: boolean): React.CSSProperties => ({
    padding: '9px 13px',
    borderRadius: 7,
    border: `1px solid ${active ? '#7055ad' : '#302d40'}`,
    background: active ? '#30264b' : '#171622',
    color: active ? '#cbbaff' : '#aaa6ba',
    cursor: 'pointer',
    fontSize: 12
  })

  return (
    <div style={{ marginTop: 24 }}>
      <div style={{
        display: 'grid',
        gridTemplateColumns: 'repeat(auto-fit, minmax(145px, 1fr))',
        gap: 12
      }}>
        {[
          { title: 'ВСЕ СОБЫТИЯ', value: events.length, color: '#bba7ff' },
          { title: 'КРИТИЧЕСКИЕ', value: criticalCount, color: '#ff4444' },
          { title: 'ВЫСОКИЙ РИСК', value: highCount, color: '#ff6868' },
          { title: 'СРЕДНИЙ РИСК', value: mediumCount, color: '#ffb454' },
          { title: 'ТРЕБУЮТ ПРОВЕРКИ', value: suspiciousCount, color: '#e5c56b' }
        ].map(item => (
          <div key={item.title} style={panel}>
            <div style={{ color: '#9692a8', fontSize: 10 }}>{item.title}</div>
            <div style={{ fontSize: 27, fontWeight: 700, marginTop: 10, color: item.color }}>
              {item.value}
            </div>
          </div>
        ))}
      </div>

      <div style={{ ...panel, marginTop: 16 }}>
        <div style={{
          display: 'flex', justifyContent: 'space-between',
          alignItems: 'center', flexWrap: 'wrap', gap: 12
        }}>
          <div>
            <strong style={{ fontSize: 17 }}>SENTINEL X — Анализ событий</strong>
            <div style={{ color: '#9692a8', fontSize: 12, marginTop: 6 }}>
              Windows Event Log · Последнее обновление: {updated || '—'}
            </div>
          </div>
          <button onClick={loadEvents} disabled={loading} style={buttonStyle(false)}>
            <RefreshCw size={14} style={{ verticalAlign: 'middle', marginRight: 7 }}/>
            {loading ? 'Загрузка...' : 'Обновить'}
          </button>
        </div>

        {error && (
          <div style={{ marginTop: 14, padding: 12, borderRadius: 8, background: '#3b2028', color: '#ff8585' }}>
            Ошибка загрузки: {error}
          </div>
        )}

        <div style={{
          display: 'flex', flexWrap: 'wrap', gap: 10, marginTop: 18
        }}>
          <div style={{
            flex: '1 1 230px', display: 'flex', alignItems: 'center',
            gap: 9, background: '#100f18', border: '1px solid #302d40',
            borderRadius: 8, padding: '0 12px'
          }}>
            <Search size={16} color="#9692a8"/>
            <input
              value={search}
              onChange={e => setSearch(e.target.value)}
              placeholder="Поиск по ID, источнику, описанию..."
              style={{
                flex: 1, minWidth: 0, padding: 12, background: 'transparent',
                border: 0, outline: 0, color: '#f2efff'
              }}
            />
            {search && (
              <button onClick={() => setSearch('')} style={{
                background: 'transparent', border: 0, color: '#aaa6ba', cursor: 'pointer'
              }}>
                <X size={15}/>
              </button>
            )}
          </div>

          <select value={logFilter} onChange={e => setLogFilter(e.target.value)}
            style={{ background: '#100f18', color: '#cbbaff', border: '1px solid #302d40', borderRadius: 8, padding: 10 }}>
            <option>Все</option>
            <option>System</option>
            <option>Application</option>
            <option>Security</option>
          </select>

          <select value={riskFilter} onChange={e => setRiskFilter(e.target.value)}
            style={{ background: '#100f18', color: '#cbbaff', border: '1px solid #302d40', borderRadius: 8, padding: 10 }}>
            <option>Все</option>
            <option>Подозрительные</option>
            <option>Критические</option>
            <option>Ошибки</option>
          </select>
        </div>

        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginTop: 15 }}>
          {['Все', 'Подозрительные', 'Критические', 'Ошибки'].map(filter => (
            <button key={filter} onClick={() => setRiskFilter(filter)} style={buttonStyle(riskFilter === filter)}>
              {filter}
            </button>
          ))}
        </div>

        <div style={{ color: '#9692a8', fontSize: 12, marginTop: 15 }}>
          Найдено: {filtered.length} из {events.length} · Подозрительных: {suspiciousCount}
        </div>
      </div>

      <div style={{ ...panel, marginTop: 16, padding: 0, overflow: 'hidden' }}>
        <div style={{ padding: 16, borderBottom: '1px solid #302d40' }}>
          <strong>РЕЗУЛЬТАТЫ АНАЛИЗА</strong>
        </div>

        {filtered.length === 0 ? (
          <div style={{ padding: 30, textAlign: 'center', color: '#9692a8' }}>
            {loading ? 'Загрузка событий...' : 'События не найдены. Измени фильтры или поисковый запрос.'}
          </div>
        ) : filtered.map(({ event, risk }, index) => {
          const isSelected = selected === event
          const eventTime = event.timeCreated || event.time || event.timestamp
          return (
            <div key={`${event.log}-${event.id}-${index}`}
              onClick={() => setSelected(isSelected ? null : event)}
              style={{
                padding: 16, borderBottom: '1px solid #302d40',
                cursor: 'pointer', background: isSelected ? '#242035' : 'transparent'
              }}>
              <div style={{
                display: 'flex', justifyContent: 'space-between',
                alignItems: 'center', gap: 12, flexWrap: 'wrap'
              }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 9, flexWrap: 'wrap' }}>
                  <span style={{
                    color: risk.color, border: `1px solid ${risk.color}`,
                    borderRadius: 5, padding: '4px 8px', fontSize: 11, fontWeight: 700
                  }}>{risk.name}</span>
                  <strong style={{ fontSize: 13 }}>ID {event.id}</strong>
                  <span style={{
                    color: '#bba7ff', background: '#30264b',
                    padding: '4px 7px', borderRadius: 5, fontSize: 11
                  }}>{event.log || 'Неизвестный журнал'}</span>
                  <span style={{ color: '#9692a8', fontSize: 11 }}>
                    {event.level || 'Уровень не указан'}
                  </span>
                </div>
                <ChevronDown size={16} color="#9692a8"
                  style={{ transform: isSelected ? 'rotate(180deg)' : 'none' }}/>
              </div>

              <div style={{ marginTop: 10, fontSize: 13, color: '#e1ddec' }}>
                {event.provider || 'Неизвестный источник'}
              </div>
              <div style={{
                marginTop: 6, fontSize: 12, color: '#9692a8',
                overflowWrap: 'anywhere'
              }}>
                {(event.message || 'Описание отсутствует').slice(0, 220)}
                {(event.message?.length || 0) > 220 ? '...' : ''}
              </div>

              {isSelected && (
                <div style={{
                  marginTop: 14, padding: 15, borderRadius: 8,
                  background: '#100f18', border: '1px solid #302d40'
                }}>
                  <div style={{ color: risk.color, fontWeight: 700, fontSize: 13 }}>
                    ОЦЕНКА SENTINEL X: {risk.name.toUpperCase()}
                  </div>
                  <p style={{ color: '#d5d0e2', fontSize: 12, lineHeight: 1.6 }}>
                    {risk.reason}
                  </p>
                  <div style={{ color: '#9692a8', fontSize: 12, marginBottom: 10 }}>
                    Источник: {event.provider || 'Не указан'} · ID: {event.id} · Журнал: {event.log || 'Не указан'}
                  </div>
                  <div style={{ color: '#bba7ff', fontSize: 12, marginBottom: 8 }}>
                    ВРЕМЯ СОБЫТИЯ: {eventTime || 'Не указано'}
                  </div>
                  <div style={{ color: '#bba7ff', fontSize: 12, marginBottom: 8 }}>
                    ПОЛНОЕ СООБЩЕНИЕ
                  </div>
                  <pre style={{
                    margin: 0, whiteSpace: 'pre-wrap', overflowWrap: 'anywhere',
                    fontSize: 12, lineHeight: 1.7, color: '#d5d0e2',
                    fontFamily: 'Consolas, monospace'
                  }}>{event.message || 'Описание отсутствует'}</pre>
                </div>
              )}
            </div>
          )
        })}
      </div>

      <div style={{ color: '#777386', fontSize: 11, marginTop: 12, lineHeight: 1.6 }}>
        Анализ основан на локальных правилах и ID событий Windows. Это предварительная оценка, а не подтверждение кибератаки. События 4624 и 4672 сами по себе не считаются угрозами.
        Автообновление выполняется каждые 15 секунд.
      </div>
    </div>
  )
}

function App() {
  const [metrics, setMetrics] = useState<Metrics | null>(null)
  const [connected, setConnected] = useState(false)
  const [error, setError] = useState('')
  const [updated, setUpdated] = useState('')
  const [page, setPage] = useState('Обзор')
  const [loading, setLoading] = useState(false)

  async function loadMetrics() {
    try {
      const response = await fetch(`${API}/metrics`)
      if (!response.ok) throw new Error(`Ошибка API: ${response.status}`)
      const result: Metrics = await response.json()

      setMetrics(result)
      setConnected(true)
      setError('')
      setUpdated(new Date().toLocaleTimeString('ru-RU'))
    } catch (e) {
      setConnected(false)
      setError(e instanceof Error ? e.message : 'Нет соединения с сервером')
    }
  }

  async function refresh() {
    setLoading(true)
    await loadMetrics()
    setLoading(false)
  }

  useEffect(() => {
    loadMetrics()
    const timer = window.setInterval(loadMetrics, 2000)
    return () => window.clearInterval(timer)
  }, [])

  const card = (icon: React.ReactNode, title: string, value: string, subtitle: string) => (
    <div style={{ ...panel, minWidth: 0 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <span style={muted}>{title}</span>
        {icon}
      </div>
      <div style={{ fontSize: 30, fontWeight: 700, marginTop: 18, color: '#f2efff' }}>{value}</div>
      <div style={{ ...muted, marginTop: 8 }}>{subtitle}</div>
    </div>
  )

  return (
    <div style={{
      minHeight: '100vh',
      background: '#100f18',
      color: '#f2efff',
      fontFamily: 'Inter, Segoe UI, sans-serif',
      display: 'flex'
    }}>
      <aside style={{
        width: 235, flexShrink: 0, background: '#151420',
        borderRight: '1px solid #302d40', padding: 20,
        display: 'flex', flexDirection: 'column', gap: 12
      }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 12, marginBottom: 28 }}>
          <Shield color="#9471ff" size={30}/>
          <div>
            <strong style={{ fontSize: 20 }}>SENTINEL <span style={{ color: '#9471ff' }}>X</span></strong>
            <div style={{ ...muted, fontSize: 9, letterSpacing: 2 }}>ЦЕНТР МОНИТОРИНГА</div>
          </div>
        </div>

        <div style={{ ...muted, letterSpacing: 1, marginBottom: 5 }}>ГЛАВНОЕ МЕНЮ</div>
        {[
          ['Обзор', Monitor],
          ['Разведка угроз', Radar],
          ['Системные события', Activity],
          ['Процессы', Activity],
          ['Сеть', Wifi],
          ['Система', Server],
          ['Отчёты', Activity]
        ].map(([name, Icon]) => {
          const I = Icon as typeof Monitor
          return (
            <button key={name as string} onClick={() => setPage(name as string)}
              style={{
                display: 'flex', alignItems: 'center', gap: 12,
                padding: '12px 14px', borderRadius: 8, border: 0,
                cursor: 'pointer', textAlign: 'left',
                background: page === name ? '#30264b' : 'transparent',
                color: page === name ? '#bba7ff' : '#aaa6ba',
                fontSize: 14
              }}>
              <I size={18}/>{name as string}
            </button>
          )
        })}

        <div style={{ marginTop: 'auto', ...panel, padding: 14 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            {connected
              ? <CheckCircle size={17} color="#36d6a0"/>
              : <AlertTriangle size={17} color="#ff6868"/>}
            <strong style={{ fontSize: 12 }}>СОСТОЯНИЕ СЕРВЕРА</strong>
          </div>
          <div style={{ marginTop: 10, fontSize: 13, color: connected ? '#36d6a0' : '#ff6868' }}>
            {connected ? 'Подключено' : 'Нет соединения'}
          </div>
          <div style={{ ...muted, marginTop: 5 }}>Локальный сборщик данных</div>
        </div>
      </aside>

      <main style={{ flex: 1, minWidth: 0, padding: '28px 32px' }}>
        <header style={{
          display: 'flex', justifyContent: 'space-between',
          alignItems: 'center', flexWrap: 'wrap', gap: 15,
          borderBottom: '1px solid #302d40', paddingBottom: 22
        }}>
          <div>
            <div style={muted}>SENTINEL X / МОНИТОРИНГ</div>
            <h1 style={{ fontSize: 28, margin: '8px 0 4px' }}>{page}</h1>
            <div style={muted}>Мониторинг реального состояния компьютера</div>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 14 }}>
            <span style={{ color: connected ? '#36d6a0' : '#ff6868', fontSize: 13 }}>
              ● {connected ? 'СИСТЕМА В СЕТИ' : 'СЕРВЕР НЕДОСТУПЕН'}
            </span>
            <button onClick={refresh} style={{
              background: '#30264b', color: '#cbbaff', border: '1px solid #55447e',
              borderRadius: 8, padding: '10px 14px', cursor: 'pointer',
              display: 'flex', gap: 8, alignItems: 'center'
            }}>
              <RefreshCw size={15}/> Обновить
            </button>
          </div>
        </header>

        {page === 'Разведка угроз' ? <ThreatIntel/> : page === 'Системные события' ? (
          <WindowsEvents/>
        ) : ['Процессы', 'Сеть', 'Система', 'Отчёты'].includes(page) ? (
          <Operations page={page}/>
        ) : (
          <>
            {!connected && (
              <div style={{
                ...panel, marginTop: 22, borderColor: '#8d4545',
                color: '#ff8585'
              }}>
                <AlertTriangle size={18} style={{ verticalAlign: 'middle', marginRight: 8 }}/>
                Нет связи с backend. Проверь, запущен ли node server.cjs.
                {error && <div style={{ ...muted, marginTop: 8 }}>{error}</div>}
              </div>
            )}

            <div style={{ margin: '24px 0 14px', fontSize: 15, fontWeight: 600 }}>
              ОСНОВНЫЕ ПОКАЗАТЕЛИ
              <span style={{ ...muted, marginLeft: 12, fontWeight: 400 }}>Автообновление: 2 секунды</span>
            </div>

            <div style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(190px, 1fr))',
              gap: 15
            }}>
              {card(<Cpu color="#a88aff"/>, 'ЗАГРУЗКА ПРОЦЕССОРА',
                metrics ? `${metrics.cpu.usage}%` : '—',
                metrics ? `${metrics.cpu.cores} логических ядер` : 'Ожидание данных')}
              {card(<MemoryStick color="#39c9ad"/>, 'ОПЕРАТИВНАЯ ПАМЯТЬ',
                metrics ? `${metrics.memory.usage}%` : '—',
                metrics ? `${bytes(metrics.memory.used)} из ${bytes(metrics.memory.total)}` : 'Ожидание данных')}
              {card(<HardDrive color="#ffad66"/>, 'ДИСКОВЫЕ НАКОПИТЕЛИ',
                metrics ? `${metrics.disks.length} шт.` : '—',
                metrics ? `Заполнено: ${metrics.disks.length ? Math.max(...metrics.disks.map(d => d.usage)).toFixed(1) : 0}% макс.` : 'Ожидание данных')}
              {card(<Activity color="#54b9ff"/>, 'СЕТЕВЫЕ ИНТЕРФЕЙСЫ',
                metrics ? `${metrics.network.length}` : '—',
                'Обнаружено интерфейсов')}
            </div>

            <section style={{ ...panel, marginTop: 20 }}>
              <h2 style={{ fontSize: 17, marginTop: 0 }}>Состояние процессора и системы</h2>
              <div style={{
                display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))',
                gap: 20, marginTop: 18
              }}>
                <div>
                  <div style={muted}>МОДЕЛЬ ПРОЦЕССОРА</div>
                  <strong>{metrics?.system.processor || 'Нет данных'}</strong>
                </div>
                <div>
                  <div style={muted}>ОПЕРАЦИОННАЯ СИСТЕМА</div>
                  <strong>{metrics?.system.distro || 'Нет данных'}</strong>
                </div>
                <div>
                  <div style={muted}>ИМЯ КОМПЬЮТЕРА</div>
                  <strong>{metrics?.system.hostname || 'Нет данных'}</strong>
                </div>
                <div>
                  <div style={muted}>ВРЕМЯ РАБОТЫ</div>
                  <strong>{metrics ? duration(metrics.system.uptime) : 'Нет данных'}</strong>
                </div>
              </div>
              <div style={{ marginTop: 22 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', gap: 10 }}>
                  <span>Загрузка CPU</span>
                  <strong>{metrics ? `${metrics.cpu.usage}%` : '—'}</strong>
                </div>
                <div style={{ height: 8, background: '#302d40', borderRadius: 8, marginTop: 9, overflow: 'hidden' }}>
                  <div style={{
                    height: '100%', width: `${Math.min(metrics?.cpu.usage || 0, 100)}%`,
                    background: '#9471ff', borderRadius: 8, transition: 'width .4s'
                  }}/>
                </div>
              </div>
              <div style={{ marginTop: 20 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', gap: 10 }}>
                  <span>Использование RAM</span>
                  <strong>{metrics ? `${metrics.memory.usage}%` : '—'}</strong>
                </div>
                <div style={{ height: 8, background: '#302d40', borderRadius: 8, marginTop: 9, overflow: 'hidden' }}>
                  <div style={{
                    height: '100%', width: `${Math.min(metrics?.memory.usage || 0, 100)}%`,
                    background: '#39c9ad', borderRadius: 8, transition: 'width .4s'
                  }}/>
                </div>
              </div>
            </section>

            <section style={{ ...panel, marginTop: 20 }}>
              <h2 style={{ fontSize: 17, marginTop: 0 }}>
                <HardDrive size={18} style={{ verticalAlign: 'middle', marginRight: 9 }}/>
                Состояние дисков
              </h2>
              {metrics?.disks.map(disk => (
                <div key={disk.mount} style={{ marginTop: 20 }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', gap: 12, flexWrap: 'wrap' }}>
                    <strong>{disk.mount}</strong>
                    <span style={{ color: disk.usage >= 90 ? '#ff7777' : '#b9b4c9' }}>
                      {disk.usage}% занято
                    </span>
                  </div>
                  <div style={{ height: 9, background: '#302d40', borderRadius: 8, marginTop: 9, overflow: 'hidden' }}>
                    <div style={{
                      height: '100%', width: `${Math.min(disk.usage, 100)}%`,
                      background: disk.usage >= 90 ? '#ff6868' : '#9471ff',
                      borderRadius: 8
                    }}/>
                  </div>
                  <div style={{ ...muted, marginTop: 7 }}>
                    Использовано {bytes(disk.used)} · Свободно {bytes(disk.available)} · Всего {bytes(disk.size)}
                  </div>
                  {disk.usage >= 90 && (
                    <div style={{ color: '#ff8585', fontSize: 12, marginTop: 6 }}>
                      <AlertTriangle size={13} style={{ verticalAlign: 'middle', marginRight: 5 }}/>
                      Мало свободного места. Рекомендуется проверить диск.
                    </div>
                  )}
                </div>
              ))}
              {!metrics && <p style={muted}>Ожидание данных от сервера...</p>}
            </section>

            <section style={{ ...panel, marginTop: 20 }}>
              <h2 style={{ fontSize: 17, marginTop: 0 }}>
                <Wifi size={18} style={{ verticalAlign: 'middle', marginRight: 9 }}/>
                Сетевые интерфейсы
              </h2>
              {metrics?.network.map((item, index) => (
                <div key={`${item.interface}-${index}`} style={{
                  padding: '14px 0', borderBottom: '1px solid #302d40'
                }}>
                  <strong>{item.interface}</strong>
                  <div style={{ ...muted, marginTop: 7 }}>
                    Получено: {bytes(item.received)} · Отправлено: {bytes(item.transmitted)}
                  </div>
                </div>
              ))}
              {!metrics?.network.length && <p style={muted}>Сетевые интерфейсы не обнаружены.</p>}
            </section>

            <section style={{ ...panel, marginTop: 20 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 9 }}>
                <Server size={18} color="#9471ff"/>
                <strong>СОСТОЯНИЕ СБОРА ДАННЫХ</strong>
              </div>
              <div style={{ ...muted, marginTop: 12 }}>
                <Clock size={14} style={{ verticalAlign: 'middle', marginRight: 6 }}/>
                Последнее обновление: {updated || 'Ожидание'}
              </div>
              <div style={{ ...muted, marginTop: 7 }}>
                Источник: локальный API {API}/metrics
              </div>
              <div style={{ ...muted, marginTop: 7 }}>
                {loading ? 'Выполняется обновление...' : 'Автоматическое обновление активно'}
              </div>
            </section>
          </>
        )}

        <footer style={{
          marginTop: 28, padding: '18px 0',
          borderTop: '1px solid #302d40', ...muted
        }}>
          © 2026 SENTINEL X · МОНИТОРИНГ СИСТЕМНЫХ РЕСУРСОВ
        </footer>
      </main>
    </div>
  )
}

export default App

