import { useEffect, useState } from 'react'
import {
  ChevronRight,
  Network,
  ScanLine,
  KeyRound,
  Terminal,
  Radio,
} from 'lucide-react'
import { api, messages, Modal, when } from './common'
import { eventLabel, serviceLabel } from './Catalog'
import { type Snapshot, type EventRow, type Finding } from './types'

const time = new Intl.DateTimeFormat('de', {
  hour: '2-digit',
  minute: '2-digit',
}).format
const reason = (f: Finding) =>
  ({
    spread: f.sensors.length + ' Sensoren kontaktiert',
    repeated: f.logins + ' Anmeldeversuche',
    services: f.services.length + ' Dienste angesprochen',
    login: 'Anmeldeversuch',
    contact: 'Köderkontakt',
    command: 'Befehl am Köder',
    download: 'Download-Ereignis',
    alert: 'Warnung des Sensors',
  })[f.reason]

function Evidence({
  finding: f,
  sensor,
  close,
  select,
}: {
  finding: Finding
  sensor: string
  close: () => void
  select: (e: EventRow) => void
}) {
  const [rows, set] = useState<EventRow[]>()
  const [err, fail] = useState('')
  useEffect(() => {
    let active = true
    const params = new URLSearchParams({
      ip: f.ip,
      start: f.start,
      end: f.end,
      sensor,
    })
    api<EventRow[]>('evidence?' + params)
      .then((v) => {
        if (active) set(v)
      })
      .catch((e) => {
        if (active) fail(messages(e))
      })
    return () => {
      active = false
    }
  }, [f, sensor])
  return (
    <Modal title={f.ip} close={close}>
      <div>
        <h2>{reason(f)}</h2>
        <p>
          {when(f.start)} – {when(f.end)}
        </p>
      </div>
      <dl>
        <div>
          <dt>Kontakte im Zeitfenster</dt>
          <dd>
            {f.count} von {f.total}
          </dd>
        </div>
        <div>
          <dt>Sensoren</dt>
          <dd>{f.sensors.join(', ')}</dd>
        </div>
        <div>
          <dt>Dienste</dt>
          <dd>{f.services.join(', ').toUpperCase()}</dd>
        </div>
      </dl>
      <p>
        {f.scanner
          ? 'Bekannter Scanner. Prüfe, ob die Aktion zum Prüfauftrag gehört. '
          : 'Prüfe zuerst geplante IT-Scans. '}
        Gleiche die IP und Uhrzeit mit DHCP-, VPN- oder Geräteprotokollen ab.
        Eine IP allein identifiziert keine Person.
      </p>
      {err ? (
        <p role="alert">{err}</p>
      ) : !rows ? (
        <p>Lädt …</p>
      ) : !rows.length ? (
        <p>Keine Ereignisse mehr verfügbar.</p>
      ) : (
        <div className="evidence">
          {f.count > 100 && <p>Letzte 100 Ereignisse</p>}
          {rows.map((e) => (
            <button key={e.sensor + e.id} onClick={() => select(e)}>
              <span>
                <b>
                  {eventLabel(e)} · {serviceLabel(e.service)}
                </b>
                <small>{e.sensor}</small>
              </span>
              <time>{new Date(e.timestamp).toLocaleTimeString('de')}</time>
              <ChevronRight size={14} />
            </button>
          ))}
        </div>
      )}
    </Modal>
  )
}

export function Findings({
  data,
  onEvent,
}: {
  data: Snapshot
  onEvent: (e: EventRow) => void
}) {
  const [selected, inspect] = useState<Finding>()
  const [urgent, filter] = useState(false)
  const { items, scanners, count, urgent: high } = data.findings
  const list = items.filter((f) => !urgent || f.level === 3)
  return (
    <section className="ov-card ov-chart contacts">
      <div className="ov-heading">
        <h2>Interne Quellen</h2>
        <button
          className="urgent"
          aria-pressed={urgent}
          title="Nur dringende Hinweise"
          onClick={() => filter(!urgent)}
        >
          {high} dringend
        </button>
      </div>
      <div className="find-list">
        {list.map((f) => {
          const Icon =
            f.reason === 'spread'
              ? Network
              : f.reason === 'services'
                ? ScanLine
                : ['login', 'repeated'].includes(f.reason)
                  ? KeyRound
                  : f.reason === 'contact'
                    ? Radio
                    : Terminal
          const end = new Date(f.end)
          return (
            <button
              key={f.ip}
              onClick={() => inspect(f)}
              className={'find-row level-' + f.level}
            >
              <i>
                <Icon size={16} />
              </i>
              <span>
                <b>{f.ip}</b>
                <small>
                  {reason(f)}
                  {f.scanner ? ' · Scanner' : ''}
                </small>
              </span>
              <time title={when(f.end)}>
                {end.toDateString() === new Date().toDateString()
                  ? time(end)
                  : end.toLocaleDateString('de', {
                      day: '2-digit',
                      month: '2-digit',
                    })}
              </time>
              <ChevronRight size={15} />
            </button>
          )
        })}
        {!list.length && (
          <p>
            {urgent
              ? 'Keine dringenden Hinweise.'
              : 'Keine ungeklärten internen Kontakte im Zeitraum.'}
          </p>
        )}
      </div>
      <div className="find-info">
        {list.length} von {urgent ? high : count} Quellen · 10-Minuten-Fenster
        {scanners
          ? ' · ' +
            scanners +
            ' bekannte Scanner-IP' +
            (scanners > 1 ? 's' : '')
          : ''}
      </div>
      {selected && (
        <Evidence
          finding={selected}
          sensor={data.selected}
          close={() => inspect(undefined)}
          select={(e) => {
            inspect(undefined)
            onEvent(e)
          }}
        />
      )}
    </section>
  )
}
