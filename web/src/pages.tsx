import { useEffect, useState } from 'react'
import {
  ListFilter,
  ArrowRight,
  ChevronRight,
  Plus,
  Trash2,
} from 'lucide-react'
import { Button } from './components/ui/button'
import {
  api,
  Modal,
  Token,
  Table,
  Selector,
  NameInput,
  PasswordInput,
  when,
  number,
  messages,
  type User,
} from './common'
import {
  SourceInfo,
  sourceOptions,
  eventLabel,
  serviceLabel,
  eventSource,
} from './Catalog'
import { kindLabel, type Snapshot, type EventRow } from './types'

export function EventDetails({
  event: e,
  close,
}: {
  event: EventRow
  close: () => void
}) {
  return (
    <Modal title="Ereignisdetails" close={close}>
      <dl>
        {Object.entries({
          'Quell-IP': e.source_ip,
          Zeitpunkt: when(e.timestamp),
          Dienst: serviceLabel(e.service),
          Zielport: e.port || '–',
          Ereignis: eventLabel(e),
          [eventSource(e.honeypot)?.ports ? 'Honeypot' : 'Datenquelle']: (
            <SourceInfo id={e.honeypot} />
          ),
          Sensor: e.sensor,
        }).map(([k, v]) => (
          <div key={k}>
            <dt>{k}</dt>
            <dd>{v}</dd>
          </div>
        ))}
      </dl>
    </Modal>
  )
}

function sourceFromHash() {
  const source = new URLSearchParams(location.hash.split('?')[1]).get('source')
  return source && eventSource(source) ? source : ''
}

export function Events({
  data,
  select,
}: {
  data: Snapshot
  select: (e: EventRow) => void
}) {
  const [query, search] = useState('')
  const [limit, more] = useState(40)
  const [source, setSource] = useState(sourceFromHash)
  useEffect(() => {
    function sync() {
      setSource(sourceFromHash())
      more(40)
    }
    window.addEventListener('hashchange', sync)
    return () => window.removeEventListener('hashchange', sync)
  }, [])
  const filtered = data.events.filter(
    (e) =>
      (!source || source === e.honeypot) &&
      [
        e.source_ip,
        e.port || '',
        e.service,
        serviceLabel(e.service),
        e.sensor,
        kindLabel[e.kind],
        eventLabel(e),
        e.honeypot,
        eventSource(e.honeypot)?.name,
      ]
        .join(' ')
        .toLowerCase()
        .includes(query.trim().toLowerCase()),
  )
  return (
    <section className="box stack events-page">
      <div className="between">
        <div className="event-filters">
          <input
            type="search"
            value={query}
            className="search"
            placeholder="IP, Sensor, Dienst oder Port"
            aria-label="Ereignisse suchen"
            onChange={(e) => {
              search(e.target.value)
              more(40)
            }}
          />
          <Selector
            icon={ListFilter}
            label="Datenquelle"
            options={[['', 'Alle Datenquellen'], ...sourceOptions]}
            value={source}
            change={(id) => {
              location.hash = id ? 'events?source=' + id : 'events'
            }}
          />
        </div>
        <p>
          {filtered.length} Treffer in den letzten {data.events.length}{' '}
          Ereignissen
        </p>
      </div>
      <Table
        labels={[
          'Zeit',
          'Quell-IP',
          'Datenquelle',
          'Dienst',
          'Port',
          'Ereignis',
          'Sensor',
          '',
        ]}
      >
        {filtered.slice(0, limit).map((e) => (
          <tr data-open key={e.sensor + e.id} onClick={() => select(e)}>
            <td className="mono">{when(e.timestamp)}</td>
            <td>
              <button className="mono">{e.source_ip}</button>
            </td>
            <td>
              <SourceInfo id={e.honeypot} />
            </td>
            <td>{serviceLabel(e.service)}</td>
            <td>{e.port || '–'}</td>
            <td>{eventLabel(e)}</td>
            <td>{e.sensor}</td>
            <td>
              <ChevronRight size={15} />
            </td>
          </tr>
        ))}
      </Table>
      {!filtered.length && <p>Keine passenden Ereignisse.</p>}
      {filtered.length > limit && (
        <Button variant="secondary" onClick={() => more(limit + 40)}>
          Weitere anzeigen
        </Button>
      )}
    </section>
  )
}

export function Analysis({ data, ai }: { data: Snapshot; ai: boolean }) {
  const [text, set] = useState('')
  const [busy, wait] = useState(false)
  const peak = data.series.reduce((a, b) => (a.count > b.count ? a : b))
  const lead = data.services[0]
  return (
    <div className="stack">
      <div className="split">
        <section className="box stack">
          <h2>Dienste</h2>
          {data.services.map((s) => (
            <div key={s.service}>
              <div className="between">
                <b>{s.service.toUpperCase()}</b>
                <span className="mono">
                  {number(s.count)} ·{' '}
                  {((100 * s.count) / data.total).toLocaleString('de', {
                    maximumFractionDigits: 1,
                  })}{' '}
                  %
                </span>
              </div>
              <div className="bar">
                <div style={{ width: (100 * s.count) / data.total + '%' }} />
              </div>
            </div>
          ))}
          {!lead && <p>Keine Ereignisse im Zeitraum.</p>}
        </section>
        <section className="box stack">
          <h2>Aktivitätsmuster</h2>
          <p>
            {data.findings.count} interne Quellen zur Prüfung, davon{' '}
            {data.findings.urgent} dringend. Ein Hinweis umfasst bis zu zehn
            Minuten. Die Übersicht zeigt pro IP den neuesten Treffer der
            höchsten Stufe.
          </p>
          {lead ? (
            <>
              <p>
                Auf {lead.service.toUpperCase()} entfallen {number(lead.count)}{' '}
                von {number(data.total)} Ereignissen. Über alle Dienste hinweg
                wurden {number(data.sources)} unterschiedliche Quell-IPs
                beobachtet.
              </p>
              <p>
                Das aktivste Zeitfenster begann am {when(peak.timestamp)}.
                Innerhalb von {(data.hours * 75) / 60} Minuten meldeten die
                Sensoren {number(peak.count)} Ereignisse von{' '}
                {number(peak.sources)} IPs.
              </p>
              <p>
                {number(data.high)} Ereignisse im gesamten Zeitraum haben hohe
                Priorität. Dazu zählen Befehle, Downloads und Warnungen. Prüfe
                diese im Kontext des betroffenen Sensors.
              </p>
            </>
          ) : (
            <p>Für die Analyse werden Ereignisse benötigt.</p>
          )}
        </section>
      </div>
      <section className="box stack">
        <div className="between">
          <h2>KI-Analyse</h2>
          {ai && (
            <Button
              disabled={busy || !lead}
              onClick={async () => {
                wait(true)
                try {
                  set(
                    (
                      await api<{ text: string }>('analysis', {
                        sensor: data.selected,
                        hours: data.hours,
                      })
                    ).text,
                  )
                } catch (e) {
                  set(messages(e))
                } finally {
                  wait(false)
                }
              }}
            >
              {busy ? 'Analysiert …' : 'Analyse starten'}
              <ArrowRight size={15} />
            </Button>
          )}
        </div>
        <p>
          {ai
            ? 'Beim Start erhält das konfigurierte Modell nur zusammengefasste Zählwerte für diesen Zeitraum. Prüfe die Ergebnisse vor einer Entscheidung.'
            : 'Kein Modell verbunden. Für eine KI-Auswertung am Hive einen HTTPS-Endpunkt und ein Modell einrichten. Die lokale Statistik bleibt verfügbar.'}
        </p>
        {text && <div className="whitespace-pre-wrap">{text}</div>}
      </section>
    </div>
  )
}

type Audit = {
  timestamp: string
  actor: string
  action: string
  target: string
}
type Action = {
  title: string
  path: string
  description: string
  method: 'POST' | 'DELETE'
  form?: 'sensor' | 'account'
}
type AdminProps = {
  page: number
  user: User
  data: Snapshot
  refresh: () => void
  version: number
  inspect: (id: string) => void
}
export function Administration({
  page,
  user,
  data,
  refresh,
  version,
  inspect,
}: AdminProps) {
  const admin = user.role === 'admin'
  const [action, ask] = useState<Action>()
  const [error, fail] = useState('')
  const [problem, warn] = useState('')
  const [token, show] = useState('')
  const [busy, wait] = useState(false)
  const [users, members] = useState<User[]>([])
  const [audit, history] = useState<Audit[]>([])
  useEffect(() => {
    let active = true
    async function load() {
      if (page !== 5 && page !== 6) return
      try {
        const result = await api(page === 5 ? 'users' : 'audit')
        if (!active) return
        if (page === 5) members(result as User[])
        if (page === 6) history(result as Audit[])
        fail('')
      } catch (e) {
        if (active) fail(messages(e))
      }
    }
    load()
    return () => {
      active = false
    }
  }, [page, version])
  function close() {
    if (!busy) {
      ask(undefined)
      show('')
      warn('')
    }
  }
  async function run(body: object) {
    if (!action || busy) return
    wait(true)
    try {
      const res = await api<{ token?: string }>(
        action.path,
        body,
        action.method,
      )
      if (res.token) show(res.token)
      else ask(undefined)
      warn('')
      refresh()
    } catch (e) {
      warn(messages(e))
    } finally {
      wait(false)
    }
  }
  return (
    <div className="stack">
      {error && <p role="alert">{error}</p>}
      {page === 3 && (
        <section className="box stack">
          <div className="between">
            <p>
              {data.sensors.filter((s) => s.online).length} online · Letztes
              Signal vor weniger als zwei Minuten
            </p>
            {admin && (
              <div className="row">
                <Button asChild size="sm" variant="ghost">
                  <a href="#settings">
                    Zonen &amp; Installation <ArrowRight size={14} />
                  </a>
                </Button>
                <Button
                  onClick={() =>
                    ask({
                      title: 'Sensor hinzufügen',
                      description:
                        'Vergib einen eindeutigen Namen für den Standort.',
                      path: 'sensors',
                      method: 'POST',
                      form: 'sensor',
                    })
                  }
                >
                  <Plus size={16} />
                  Sensor hinzufügen
                </Button>
              </div>
            )}
          </div>
          <Table
            labels={['Name', 'Status', 'Letztes Signal', 'Ereignisse', '']}
          >
            {data.sensors.map((s) => (
              <tr key={s.id}>
                <td>
                  <button onClick={() => inspect(s.id)} className="row">
                    {s.name}
                    <ChevronRight size={14} />
                  </button>
                  {s.zone && <span className="sensor-zone">{s.zone}</span>}
                </td>
                <td>
                  <span className="row">
                    <i className={'dot ' + (s.online ? '' : 'red')} />
                    {s.revoked
                      ? 'Widerrufen'
                      : s.online
                        ? 'Online'
                        : s.last_seen
                          ? 'Offline'
                          : 'Ausstehend'}
                  </span>
                </td>
                <td>{s.last_seen ? when(s.last_seen) : '–'}</td>
                <td>{number(s.count)}</td>
                <td>
                  {admin && !s.revoked && (
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={() =>
                        ask({
                          title: 'Schlüssel widerrufen',
                          description:
                            'Der Sensor ' +
                            s.name +
                            ' kann danach keine Daten mehr senden. Bestehende Ereignisse bleiben erhalten.',
                          path: 'sensors/' + s.id,
                          method: 'DELETE',
                        })
                      }
                    >
                      Widerrufen
                    </Button>
                  )}
                </td>
              </tr>
            ))}
          </Table>
          {!data.sensors.length && <p>Noch kein Sensor registriert.</p>}
        </section>
      )}
      {page === 5 && (
        <section className="box stack">
          <div className="between">
            <p>
              Analysten können Ereignisse und Alarme prüfen und Web Push auf
              eigenen Geräten aktivieren. Administratoren verwalten zusätzlich
              Sensoren und Benutzer, lesen das Protokoll und senden Testalarme.
            </p>
            <Button
              onClick={() =>
                ask({
                  title: 'Benutzer hinzufügen',
                  description: 'Das Passwort sicher an die Person übergeben.',
                  method: 'POST',
                  path: 'users',
                  form: 'account',
                })
              }
            >
              <Plus size={16} />
              Benutzer hinzufügen
            </Button>
          </div>
          <Table labels={['Benutzer', 'Rolle', '']}>
            {users.map((u) => (
              <tr key={u.name}>
                <td>
                  {u.name}
                  {u.name === user.name ? ' (du)' : ''}
                </td>
                <td>{u.role === 'admin' ? 'Administrator' : 'Analyst'}</td>
                <td>
                  {u.name !== user.name && (
                    <Button
                      size="icon"
                      variant="ghost"
                      aria-label={u.name + ' entfernen'}
                      onClick={() =>
                        ask({
                          title: 'Benutzer entfernen',
                          description:
                            'Konto ' +
                            u.name +
                            ' und alle zugehörigen Sitzungen löschen?',
                          path: 'users/' + encodeURIComponent(u.name),
                          method: 'DELETE',
                        })
                      }
                    >
                      <Trash2 size={16} />
                    </Button>
                  )}
                </td>
              </tr>
            ))}
          </Table>
        </section>
      )}
      {page === 6 && (
        <section className="box stack">
          <p>Die letzten 200 Anmeldungen und Verwaltungsaktionen.</p>
          <Table labels={['Zeit', 'Benutzer', 'Aktion', 'Ziel']}>
            {audit.map((a, i) => (
              <tr key={i}>
                <td className="mono">{when(a.timestamp)}</td>
                <td>{a.actor}</td>
                <td>{a.action}</td>
                <td>{a.target}</td>
              </tr>
            ))}
          </Table>
        </section>
      )}
      {action && (
        <Modal title={token ? 'Schlüssel sichern' : action.title} close={close}>
          {token ? (
            <>
              <Token value={token} demo={data.demo} />
              {action.form === 'sensor' && (
                <>
                  <p>
                    Auf dem Linux-Sensor das Installationsskript starten.
                    Hive-Adresse, Schlüssel und optional den Proxy eingeben. Bei
                    einem eigenen HTTPS-Port die vollständige Adresse verwenden,
                    etwa <code>https://ingest.example.org:8443</code>.
                  </p>
                  <code>sudo ./install-sensor.sh --profile dedicated</code>
                  <p>
                    Ist Port 22 belegt, zuerst den Schlüssel sichern. Dann unter
                    Einstellungen → Netzwerk den Installationsbefehl mit hohen
                    Ports erzeugen oder die SSH-Umstellung vorbereiten.
                  </p>
                </>
              )}
              <Button onClick={close}>Fertig</Button>
            </>
          ) : (
            <form
              className="stack"
              onSubmit={(ev) => {
                ev.preventDefault()
                run(Object.fromEntries(new FormData(ev.currentTarget)))
              }}
            >
              <p>{action.description}</p>
              {action.form && <NameInput />}
              {action.form === 'account' && (
                <>
                  <PasswordInput />
                  <label>
                    Rolle
                    <select className="control" name="role">
                      <option value="analyst">Analyst</option>
                      <option value="admin">Administrator</option>
                    </select>
                  </label>
                </>
              )}
              {problem && <p role="alert">{problem}</p>}
              <Button
                disabled={busy}
                variant={action.method === 'DELETE' ? 'destructive' : 'default'}
              >
                {action.title}
              </Button>
            </form>
          )}
        </Modal>
      )}
    </div>
  )
}
