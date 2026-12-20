import { useId, useState } from 'react'
import {
  Activity,
  ArrowRight,
  ChartColumn,
  ChartSpline,
  ChevronRight,
  Network,
  Radio,
  ShieldAlert,
  type LucideIcon,
} from 'lucide-react'
import type { Snapshot, EventRow } from './types'
import { SourceInfo, eventLabel, serviceLabel } from './Catalog'
import { Findings } from './Findings'
import './overview.css'

const fmt = new Intl.NumberFormat('de-DE').format
const time = new Intl.DateTimeFormat('de', { timeStyle: 'medium' }).format
const shortTime = new Intl.DateTimeFormat('de', {
  hour: '2-digit',
  minute: '2-digit',
}).format
const day = new Intl.DateTimeFormat('de', { day: '2-digit', month: '2-digit' })
  .format
function Plot({
  values,
  max,
  bars = false,
}: {
  values: number[]
  max: number
  bars?: boolean
}) {
  const gradient = useId()
  const step = 100 / values.length
  const y = (v: number) => 100 - (100 * v) / max
  const path =
    values
      .map((value, i) => {
        const x = step * i
        return i
          ? `C${x - 0.12 * step} ${y(values[i - 1])} ${x + 0.12 * step} ${y(value)} ${x + step / 2} ${y(value)}`
          : `M0 ${y(value)} H${step / 2}`
      })
      .join(' ') + ' H100'
  return (
    <svg viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true">
      <defs>
        <linearGradient id={gradient} x1="0" x2="0" y1="0" y2="1">
          <stop stopColor="currentColor" stopOpacity=".34" />
          <stop offset="1" stopColor="currentColor" stopOpacity=".015" />
        </linearGradient>
      </defs>
      {bars
        ? values.map((value, i) => (
            <rect
              key={i}
              x={(i + 0.16) * step}
              y={y(value)}
              width={step * 0.68}
              height={100 - y(value)}
              rx=".28"
              fill="currentColor"
            />
          ))
        : values.length > 0 && (
            <>
              <path d={path + ' V100 H0 Z'} fill={`url(#${gradient})`} />
              <path
                d={path}
                fill="none"
                stroke="currentColor"
                vectorEffect="non-scaling-stroke"
              />
            </>
          )}
    </svg>
  )
}

function Metrics({ data }: { data: Snapshot }) {
  const sensors = data.sensors.filter(
    (s) => !s.revoked && (!data.selected || data.selected === s.id),
  )
  const online = sensors.filter((s) => s.online).length
  const metrics = [
    {
      label: 'Ereignisse',
      icon: Activity,
      color: 'var(--accent)',
      value: data.total,
      values: data.series.map((s) => s.count),
    },
    {
      label: 'Quell-IPs',
      icon: Network,
      color: '#83b7ff',
      value: data.sources,
      values: data.series.map((s) => s.sources),
    },
    {
      label: 'Befehle & Warnungen',
      icon: ShieldAlert,
      color: '#fc8277',
      value: data.high,
      values: data.series.map((s) => s.high),
    },
    { label: 'Aktive Sensoren', icon: Radio, color: '#57d6a5', value: online },
  ]
  return (
    <div className="ov-metrics">
      {metrics.map(({ label, icon: Icon, color, value, values }) => (
        <div className="ov-card ov-metric" key={label} style={{ color }}>
          <div className="ov-label">
            <Icon size={16} aria-hidden />
            <span>{label}</span>
          </div>
          <div className="ov-stat">
            <strong>
              {fmt(value)}
              {!values && <small> / {sensors.length}</small>}
            </strong>
            {values ? (
              <div className="ov-spark">
                <Plot values={values} max={Math.max(...values, 1)} />
              </div>
            ) : (
              <svg className="ov-ring" viewBox="0 0 40 40" aria-hidden>
                <circle cx="20" cy="20" r="17" stroke="var(--line)" />
                <circle
                  cx="20"
                  cy="20"
                  r="17"
                  pathLength="100"
                  strokeDasharray={`${(100 * online) / (sensors.length || 1)} 100`}
                  stroke="currentColor"
                />
              </svg>
            )}
          </div>
        </div>
      ))}
    </div>
  )
}

function Switch({
  first,
  second,
  active,
  setActive,
}: {
  first: [string, LucideIcon]
  second: [string, LucideIcon]
  active: boolean
  setActive: (value: boolean) => void
}) {
  return (
    <div className="ov-switch">
      {[first, second].map(([label, Icon], i) => (
        <button
          key={label}
          aria-label={label}
          title={label}
          aria-pressed={active === !!i}
          onClick={() => setActive(!!i)}
        >
          <Icon size={15} />
        </button>
      ))}
    </div>
  )
}

function ActivityChart({ data }: { data: Snapshot }) {
  const [bars, setBars] = useState(false)
  const [highlight, setHighlight] = useState<number | null>(null)
  const { series, hours } = data
  const counts = series.map((s) => s.count)
  const minStep = Math.max(1, Math.max(...counts) / 4)
  const scale = 10 ** Math.floor(Math.log10(minStep))
  const max =
    4 *
    scale *
    ([1, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10].find(
      (n) => n * scale >= minStep && Number.isInteger(n * scale),
    ) ?? 10)
  const length = counts.length
  const interval = (hours * 3600000) / length
  const selected = highlight !== null && series[highlight]
  const pos = (((highlight ?? 0) + 0.5) * 100) / length
  const date = (i: number) =>
    new Date(Date.parse(series[0].timestamp) + (hours * 3600000 * i) / 6)
  return (
    <section className="ov-card ov-chart">
      <div className="ov-heading">
        <h2>Ereignisverlauf</h2>
        <Switch
          first={['Liniendiagramm', ChartSpline]}
          second={['Balkendiagramm', ChartColumn]}
          active={bars}
          setActive={setBars}
        />
      </div>
      {length > 0 && (
        <div
          className="ov-graph"
          role="slider"
          aria-label="Ereignisse je Zeitabschnitt"
          tabIndex={0}
          aria-valuemin={1}
          aria-valuemax={length}
          aria-valuenow={(highlight ?? 0) + 1}
          aria-valuetext={
            selected
              ? `${new Date(selected.timestamp).toLocaleString('de')}, ${fmt(selected.count)} Ereignisse`
              : undefined
          }
          onFocus={() => setHighlight(0)}
          onBlur={() => setHighlight(null)}
          onKeyDown={(e) => {
            if (e.key === 'ArrowRight' || e.key === 'ArrowUp')
              setHighlight(Math.min(length - 1, (highlight ?? 0) + 1))
            else if (e.key === 'ArrowLeft' || e.key === 'ArrowDown')
              setHighlight(Math.max(0, (highlight ?? 0) - 1))
            else if (e.key === 'Home') setHighlight(0)
            else if (e.key === 'End') setHighlight(length - 1)
            else if (e.key === 'Escape') setHighlight(null)
            else return
            e.preventDefault()
          }}
          onPointerMove={(e) => {
            const { left, width } = e.currentTarget.getBoundingClientRect()
            setHighlight(
              Math.max(
                0,
                Math.min(
                  length - 1,
                  Math.floor(((e.clientX - left) * length) / width),
                ),
              ),
            )
          }}
          onPointerLeave={() => setHighlight(null)}
        >
          {[0, 1, 2, 3, 4].map((t) => (
            <div key={t} className="ov-grid" style={{ bottom: t * 25 + '%' }}>
              <span>{fmt((t * max) / 4)}</span>
            </div>
          ))}
          <Plot values={counts} max={max} bars={bars} />
          <div className="ov-x">
            {[0, 1, 2, 3, 4, 5, 6].map((i) => (
              <span key={i}>
                {hours > 72 ? day(date(i)) : shortTime(date(i))}
              </span>
            ))}
          </div>
          {!bars && data.total > 0 && !selected && (
            <span
              className="ov-end"
              style={{ bottom: (counts[length - 1] * 100) / max + '%' }}
            />
          )}
          {selected && (
            <>
              <div className="ov-guide" style={{ left: pos + '%' }}>
                <i style={{ bottom: (selected.count / max) * 100 + '%' }} />
              </div>
              <div
                className="ov-tip"
                style={{ left: `clamp(70px, ${pos}%, 100% - 70px)` }}
              >
                {hours > 24 && day(new Date(selected.timestamp)) + ' '}
                {shortTime(new Date(selected.timestamp))} –{' '}
                {shortTime(new Date(Date.parse(selected.timestamp) + interval))}
                <strong>{fmt(selected.count)} Ereignisse</strong>
              </div>
            </>
          )}
        </div>
      )}
    </section>
  )
}

type Props = {
  data: Snapshot
  onEvent: (event: EventRow) => void
  onAll: () => void
}
export default function Overview({ data, onEvent, onAll }: Props) {
  return (
    <div className="ov-root">
      <Metrics data={data} />
      <div className="ov-charts">
        <ActivityChart data={data} />
        <Findings data={data} onEvent={onEvent} />
      </div>
      <section className="ov-card ov-recent">
        <div className="ov-heading">
          <h2>Letzte Ereignisse</h2>
          <button onClick={onAll}>
            Alle anzeigen <ArrowRight size={14} />
          </button>
        </div>
        <div className="ov-scroll">
          <table>
            <thead>
              <tr>
                <th>Zeit</th>
                <th>Quell-IP</th>
                <th>Dienst</th>
                <th>Port</th>
                <th>Ereignis</th>
                <th>Sensor</th>
                <th>Datenquelle</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {data.events.slice(0, 8).map((e) => {
                const date = new Date(e.timestamp)
                return (
                  <tr key={e.sensor + e.id} onClick={() => onEvent(e)}>
                    <td title={date.toLocaleString('de')}>
                      {day(date) !== day(new Date()) && day(date) + ' '}
                      {time(date)}
                    </td>
                    <td>
                      <button
                        onClick={(evt) => {
                          evt.stopPropagation()
                          onEvent(e)
                        }}
                        aria-label={`Details zu ${e.source_ip}, ${time(date)}`}
                      >
                        {e.source_ip}
                      </button>
                    </td>
                    <td>
                      <span className="ov-service">
                        {serviceLabel(e.service)}
                      </span>
                    </td>
                    <td>{e.port || '–'}</td>
                    <td>
                      <span className={'ov-kind ov-' + e.kind}>
                        {eventLabel(e)}
                      </span>
                    </td>
                    <td>{e.sensor}</td>
                    <td>
                      <SourceInfo id={e.honeypot} />
                    </td>
                    <td>
                      <ChevronRight size={15} aria-hidden />
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
          {!data.events.length && (
            <p>Keine Ereignisse im ausgewählten Zeitraum.</p>
          )}
        </div>
      </section>
    </div>
  )
}
