import { useEffect, useState, useRef } from 'react'
import { createRoot } from 'react-dom/client'
import {
  Activity,
  CalendarClock,
  ChartNoAxesCombined,
  ChevronRight,
  ClipboardList,
  Settings2,
  BookOpen,
  Database,
  LayoutDashboard,
  LogOut,
  Menu,
  PanelLeft,
  Pause,
  Play,
  Radio,
  RefreshCw,
  Bell,
  Users,
  X,
} from 'lucide-react'
import '@fontsource-variable/geist/index.css'
import '@fontsource-variable/geist-mono/index.css'
import './app.css'
import { Button } from './components/ui/button'
import {
  api,
  messages,
  Selector,
  PasswordInput,
  Modal,
  type Session,
} from './common'
import type { Snapshot, EventRow } from './types'
import Overview from './Overview'
import { Catalog } from './Catalog'
import { Settings } from './Settings'
import { Alerts } from './Alerts'
import { EventDetails, Events, Analysis, Administration } from './pages'

const nav = [
  ['Übersicht', LayoutDashboard],
  ['Ereignisse', Activity],
  ['Analyse', ChartNoAxesCombined],
  ['Sensoren', Radio],
  ['Alarme', Bell],
  ['Benutzer', Users],
  ['Protokoll', ClipboardList],
  ['Honeypots', BookOpen],
  ['Einstellungen', Settings2],
] as const
const routes = [
  'overview',
  'events',
  'analysis',
  'sensors',
  'alerts',
  'users',
  'audit',
  'honeypots',
  'settings',
]
const brand = (
  <div className="brand">
    <img src="/mark.svg" alt="" />
    Moneypot
  </div>
)
function Login({ demo, refresh }: { demo: boolean; refresh: () => void }) {
  const [error, setError] = useState('')
  async function submit(name: string, body: object) {
    try {
      await api(name, body)
      refresh()
    } catch (e) {
      setError(messages(e))
    }
  }
  return (
    <div className="entry">
      <form
        className="box stack"
        onSubmit={(e) => {
          e.preventDefault()
          submit('login', Object.fromEntries(new FormData(e.currentTarget)))
        }}
      >
        {brand}
        <h1>Am Hive anmelden</h1>
        <label>
          Benutzername
          <input name="name" required autoComplete="username" />
        </label>
        <PasswordInput login />
        {error && <p role="alert">{error}</p>}
        <Button>Anmelden</Button>
        {demo && (
          <Button
            type="button"
            variant="secondary"
            onClick={() => submit('preview', {})}
          >
            Lokale Demo öffnen
          </Button>
        )}
      </form>
    </div>
  )
}
function PasswordDialog({ close }: { close: () => void }) {
  const [error, setError] = useState('')
  const [saving, setSaving] = useState(false)
  const [changed, done] = useState(false)
  return (
    <Modal title="Passwort ändern" close={close}>
      {changed ? (
        <>
          <p role="status">
            Passwort geändert. Alle anderen Sitzungen und Push-Abos wurden
            entfernt.
          </p>
          <Button onClick={close}>Fertig</Button>
        </>
      ) : (
        <form
          className="stack"
          onSubmit={async (e) => {
            e.preventDefault()
            setSaving(true)
            const body = Object.fromEntries(new FormData(e.currentTarget))
            try {
              await api('password', body)
              done(true)
            } catch (e) {
              setError(messages(e))
            } finally {
              setSaving(false)
            }
          }}
        >
          <label>
            Aktuelles Passwort
            <input
              type="password"
              name="current_password"
              autoComplete="current-password"
              required
              minLength={12}
              maxLength={256}
            />
          </label>
          <label>
            Neues Passwort
            <input
              type="password"
              name="new_password"
              autoComplete="new-password"
              required
              minLength={12}
              maxLength={256}
            />
          </label>
          <p>
            Mindestens 12 Zeichen. Andere Sitzungen werden beendet und alle
            eigenen Push-Abos entfernt. Web Push anschließend bei Bedarf erneut
            einrichten.
          </p>
          {error && <p role="alert">{error}</p>}
          <Button disabled={saving}>Passwort speichern</Button>
        </form>
      )}
    </Modal>
  )
}

function Dashboard({ session, exit }: { session: Session; exit: () => void }) {
  const user = session.user!
  const admin = user.role === 'admin'
  const items = admin ? [0, 1, 2, 7, 3, 4, 5, 6, 8] : [0, 1, 2, 7, 3, 4]
  function route() {
    const i = routes.indexOf(location.hash.slice(1).split('?')[0])
    return items.includes(i) ? i : 0
  }
  const [page, setPage] = useState(route)
  const [ai, setAI] = useState(session.ai)
  const [editing, edit] = useState(false)
  const [menu, toggle] = useState(false)
  const [compact, collapse] = useState(false)
  const [hours, setHours] = useState('24')
  const [sensor, setSensor] = useState('')
  const [auto, live] = useState(true)
  const [version, bump] = useState(0)
  const [data, setData] = useState<Snapshot>()
  const [error, setError] = useState('')
  const [busy, loading] = useState(false)
  const [event, select] = useState<EventRow>()
  const [updated, stamp] = useState('')
  const seq = useRef(0)
  const refresh = () => bump((v) => v + 1)
  useEffect(() => {
    function navigate() {
      setPage(route())
      select(undefined)
      toggle(false)
      window.scrollTo(0, 0)
    }
    function escape(e: KeyboardEvent) {
      if (e.key === 'Escape') toggle(false)
    }
    window.addEventListener('hashchange', navigate)
    window.addEventListener('keydown', escape)
    return () => {
      window.removeEventListener('hashchange', navigate)
      window.removeEventListener('keydown', escape)
    }
  }, [])
  useEffect(() => {
    document.title = nav[page][0] + ' · Moneypot'
  }, [page])
  useEffect(() => {
    const key = ++seq.current
    loading(true)
    api<Snapshot>(
      'snapshot?hours=' + hours + '&sensor=' + encodeURIComponent(sensor),
    )
      .then((rows) => {
        if (key === seq.current) {
          setData(rows)
          setError('')
          stamp(new Date().toLocaleTimeString('de-DE'))
        }
      })
      .catch((e) => {
        if (key === seq.current) setError(messages(e))
      })
      .finally(() => {
        if (key === seq.current) loading(false)
      })
  }, [sensor, hours, version])
  useEffect(() => {
    if (auto) {
      const id = setInterval(() => {
        if (!document.hidden) refresh()
      }, 15000)
      return () => clearInterval(id)
    }
  }, [auto])
  return (
    <div
      className={
        'shell' + (menu ? ' opened' : '') + (compact ? ' compact' : '')
      }
    >
      {menu && (
        <button
          className="scrim"
          onClick={() => toggle(false)}
          aria-label="Menü schließen"
        />
      )}
      {editing && (
        <PasswordDialog
          close={() => {
            edit(false)
            refresh()
          }}
        />
      )}
      <aside>
        <div className="brandbar">
          {brand}
          <button
            className="mobile"
            onClick={() => toggle(false)}
            aria-label="Schließen"
          >
            <X size={20} />
          </button>
        </div>
        <nav>
          {items.map((i) => {
            const [label, Icon] = nav[i]
            return (
              <div key={label}>
                {(i === 0 || i === 3) && (
                  <div className="groupname">
                    {i === 0 ? 'Monitoring' : 'Verwaltung'}
                  </div>
                )}
                <a
                  href={'#' + routes[i]}
                  aria-current={page === i ? 'page' : undefined}
                  title={label}
                  onClick={() => toggle(false)}
                >
                  <Icon size={18} />
                  <span>{label}</span>
                  {i === 3 && data && (
                    <small>
                      {data.sensors.filter((s) => !s.revoked).length}
                    </small>
                  )}
                </a>
              </div>
            )
          })}
        </nav>
        <div className="spacer" />
        <div className="side-status">
          <i className={'dot ' + (error ? 'red' : '')} />
          <span>{error ? 'Verbindung gestört' : 'Hive verbunden'}</span>
        </div>
        <div className="account">
          {session.demo && user.name === 'alex' ? (
            <div className="avatar">AL</div>
          ) : (
            <button
              className="avatar"
              aria-label="Passwort ändern"
              title="Passwort ändern"
              onClick={() => edit(true)}
            >
              {user.name.slice(0, 2).toUpperCase()}
            </button>
          )}
          <div>
            <b>{user.name}</b>
            <span>{admin ? 'Administrator' : 'Analyst'}</span>
          </div>
          <Button
            size="icon"
            variant="ghost"
            aria-label="Abmelden"
            title="Abmelden"
            onClick={() =>
              api('logout', {})
                .then(exit)
                .catch((e) => setError(messages(e)))
            }
          >
            <LogOut size={16} />
          </Button>
        </div>
      </aside>
      <div className="workspace">
        <header>
          <button
            className="mobile"
            aria-label="Menü"
            onClick={() => toggle(true)}
          >
            <Menu size={20} />
          </button>
          <button
            className="wide"
            aria-label="Seitenleiste umschalten"
            onClick={() => collapse(!compact)}
          >
            <PanelLeft size={17} />
          </button>
          <span className="divider" />
          <a href="#overview" className="crumb">
            <Database size={15} /> Hive
          </a>
          <ChevronRight size={14} />
          <strong>{nav[page][0]}</strong>
          <div className="spacer" />

          {session.demo && (
            <span className="demo" title="Lokale, simulierte Daten">
              Demo
            </span>
          )}
          <button
            className="live"
            onClick={() => live(!auto)}
            title={
              auto
                ? 'Automatische Aktualisierung pausieren'
                : 'Alle 15 Sekunden aktualisieren'
            }
          >
            {auto ? (
              <>
                <i className={'dot ' + (error ? 'red' : '')} />
                {error ? 'Offline' : 'Live'}
                <Pause size={12} />
              </>
            ) : (
              <>
                <Play size={12} />
                Pausiert
              </>
            )}
          </button>
          <span className="divider" />
          <Button
            size="icon"
            variant="ghost"
            aria-label="Aktualisieren"
            title={'Zuletzt aktualisiert ' + updated}
            onClick={refresh}
          >
            <RefreshCw size={16} className={busy ? 'animate-spin' : ''} />
          </Button>
        </header>
        <main>
          <div className="toolbar">
            <h1>{nav[page][0]}</h1>
            <div className="filters">
              {page < 3 && (
                <Selector
                  label="Sensor"
                  icon={Radio}
                  value={sensor}
                  change={setSensor}
                  options={[
                    ['', 'Alle Sensoren'],
                    ...(data?.sensors || []).map((s) => [s.id, s.name]),
                  ]}
                />
              )}
              {page < 4 && (
                <Selector
                  label="Zeitraum"
                  icon={CalendarClock}
                  value={hours}
                  change={setHours}
                  options={[
                    ['1', 'Letzte Stunde'],
                    ['24', 'Letzte 24 Stunden'],
                    ['168', 'Letzte 7 Tage'],
                  ]}
                />
              )}
            </div>
          </div>
          {error && <p role="alert">{error}</p>}
          {data ? (
            <>
              {page === 0 && (
                <Overview
                  key={data.selected + data.hours}
                  data={data}
                  onEvent={select}
                  onAll={() => (location.hash = 'events')}
                />
              )}
              {page === 1 && <Events data={data} select={select} />}
              {page === 2 && (
                <Analysis
                  key={data.hours + ':' + data.selected}
                  data={data}
                  ai={ai}
                />
              )}
              {page === 4 && (
                <Alerts
                  admin={admin}
                  demo={session.demo}
                  version={version}
                  refresh={refresh}
                />
              )}
              {page === 7 && <Catalog />}
              {page === 8 && admin && (
                <Settings
                  data={data}
                  applied={(enabled) => {
                    setAI(enabled)
                    refresh()
                  }}
                />
              )}
              {[3, 5, 6].includes(page) && (
                <Administration
                  key={page}
                  page={page}
                  user={user}
                  data={data}
                  version={version}
                  refresh={refresh}
                  inspect={(id) => {
                    setSensor(id)
                    location.hash = 'events'
                  }}
                />
              )}
              {event && (
                <EventDetails event={event} close={() => select(undefined)} />
              )}
            </>
          ) : (
            !error && <p>Hive wird geladen …</p>
          )}
        </main>
      </div>
    </div>
  )
}
function App() {
  const [session, set] = useState<Session>()
  const [error, fail] = useState('')
  async function load(open = false) {
    try {
      let state = await api<Session>('session')
      if (open && state.demo && !state.user) {
        await api('preview', {})
        state = await api<Session>('session')
      }
      set(state)
      fail('')
    } catch (e) {
      fail(messages(e))
    }
  }
  useEffect(() => {
    load(true)
    const end = () => set((prev) => (prev ? { ...prev, user: null } : prev))
    window.addEventListener('session-end', end)
    return () => window.removeEventListener('session-end', end)
  }, [])
  if (error)
    return (
      <div className="entry">
        <div className="stack">
          <p role="alert">{error}</p>
          <Button onClick={() => load(true)}>Erneut versuchen</Button>
        </div>
      </div>
    )
  if (!session) return <div className="entry">{brand}</div>
  return session.user ? (
    <Dashboard session={session} exit={() => load()} />
  ) : (
    <Login demo={session.demo} refresh={() => load()} />
  )
}
createRoot(document.getElementById('root')!).render(<App />)
