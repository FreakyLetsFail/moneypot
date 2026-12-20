import { useEffect, useState } from 'react'
import {
  Bell,
  BellRing,
  Check,
  CircleAlert,
  Download,
  History,
  KeyRound,
  ListFilter,
  Mail,
  MessageSquare,
  Radio,
  RadioTower,
  Search,
  Send,
  Smartphone,
  Terminal,
  Unplug,
  type LucideIcon,
} from 'lucide-react'
import { api, messages, Modal, Selector, when } from './common'
import { Button } from './components/ui/button'
import { signalTitle, serviceLabel } from './Catalog'
import './alerts.css'

const kinds = {
  contact: ['Köderkontakt', Radio, 'note'],
  login: ['Anmeldeversuch', KeyRound, 'warn'],
  command: ['Befehl am Köder', Terminal, 'danger'],
  download: ['Download am Köder', Download, 'danger'],
  alert: ['Warnung des Sensors', CircleAlert, 'danger'],
  offline: ['Sensor offline', Unplug, 'danger'],
  logs: ['Logübertragung gestört', CircleAlert, 'danger'],
  recovered: ['Verbindung wiederhergestellt', RadioTower, 'ok'],
  test: ['Testalarm', Bell, 'note'],
} satisfies Record<string, [string, LucideIcon, string]>
const channels = {
  teams: ['Microsoft Teams', MessageSquare],
  email: ['E-Mail', Mail],
  push: ['Web Push', Smartphone],
} as const
const status = {
  pending: 'Ausstehend',
  sent: 'Gesendet',
  failed: 'Fehlgeschlagen',
}
type Channel = keyof typeof channels
type Alarm = {
  id: number
  timestamp: string
  kind: keyof typeof kinds
  sensor: string
  source_ip: string | null
  service: string | null
  count: number
  deliveries: { channel: Channel; status: keyof typeof status }[]
}
type Report = {
  channels: Record<Channel, boolean>
  public_key: string | null
  devices: number
  device_ids: string[]
  items: Alarm[]
}
type Props = {
  admin: boolean
  demo: boolean
  version: number
  refresh: () => void
}

function AlarmHistory({ items }: { items: Alarm[] }) {
  const [filter, setFilter] = useState('all')
  const [limit, more] = useState(12)
  const [query, search] = useState('')
  const term = query.trim().toLowerCase()
  const rows = items.filter((a) => {
    if (term.startsWith('#')) {
      if ('#' + a.id !== term) return false
    } else if (
      term &&
      ![a.source_ip, a.sensor, a.service, kinds[a.kind][0], a.id]
        .join(' ')
        .toLowerCase()
        .includes(term)
    )
      return false
    const passive = a.kind === 'alert' && a.service && signalTitle(a.service)
    const outage = ['offline', 'recovered', 'logs'].includes(a.kind)
    switch (filter) {
      case 'passive':
        return !!passive
      case 'outages':
        return outage
      case 'contacts':
        return !passive && !outage && a.kind !== 'test'
      case 'failed':
        return a.deliveries.some((d) => d.status === 'failed')
      case 'test':
        return a.kind === 'test'
      default:
        return true
    }
  })
  return (
    <section className="box alert-history">
      <div className="between">
        <h2>Alarmverlauf</h2>
        <div className="alarm-search">
          <Search size={14} aria-hidden />
          <input
            type="search"
            className="search"
            placeholder="IP, Sensor oder #ID"
            aria-label="Alarme suchen"
            value={query}
            onChange={(e) => {
              search(e.target.value)
              more(12)
            }}
          />
        </div>
        <Selector
          icon={ListFilter}
          value={filter}
          label="Alarmfilter"
          options={[
            ['all', 'Alle Alarme'],
            ['contacts', 'Köderkontakte'],
            ['passive', 'Passive Quellen'],
            ['outages', 'Sensorstatus'],
            ['failed', 'Versandfehler'],
            ['test', 'Testalarme'],
          ]}
          change={(value) => {
            setFilter(value)
            more(12)
          }}
        />
      </div>
      <ol>
        {rows.slice(0, limit).map((a) => {
          const [title, Icon, tone] = kinds[a.kind]
          const date = new Date(a.timestamp)
          const detail = [
            a.sensor,
            a.service && serviceLabel(a.service),
            a.source_ip,
          ]
            .filter(Boolean)
            .join(' · ')
          return (
            <li key={a.id}>
              <div className={'alarm-icon ' + tone}>
                <Icon size={17} />
              </div>
              <div>
                <strong>
                  {(a.kind === 'alert' &&
                    a.service &&
                    signalTitle(a.service)) ||
                    title}
                </strong>
                <span className="alarm-id">#{a.id}</span>
                {a.count > 1 && (
                  <span className="alarm-count">× {a.count}</span>
                )}
                {detail && <p className="alarm-detail">{detail}</p>}
                {a.deliveries.length > 0 && (
                  <div className="deliveries">
                    {a.deliveries.map((d, i) => (
                      <span className={d.status} key={i}>
                        <i />
                        {channels[d.channel][0]} · {status[d.status]}
                      </span>
                    ))}
                  </div>
                )}
              </div>
              <time dateTime={a.timestamp} title={when(a.timestamp)}>
                {date.toLocaleTimeString('de')}
                <br />
                {date.toDateString() === new Date().toDateString()
                  ? 'Heute'
                  : date.toLocaleDateString('de', { dateStyle: 'short' })}
              </time>
            </li>
          )
        })}
      </ol>
      {!rows.length && (
        <div className="alarm-empty">
          <History size={24} />
          {items.length
            ? 'Keine Alarme für diesen Filter.'
            : 'Noch keine Alarme.'}
        </div>
      )}
      <div className="between">
        <p>
          {Math.min(limit, rows.length)} von {rows.length} · bis zu 200 Alarme
        </p>
        {rows.length > limit && (
          <Button
            variant="secondary"
            size="sm"
            onClick={() => more(limit + 20)}
          >
            Mehr anzeigen
          </Button>
        )}
      </div>
    </section>
  )
}

async function deviceId(subscription: PushSubscription) {
  const bytes = new TextEncoder().encode(subscription.endpoint)
  const digest = await crypto.subtle.digest('SHA-256', bytes)
  return Array.from(new Uint8Array(digest), (b) =>
    b.toString(16).padStart(2, '0'),
  ).join('')
}
async function currentDevice() {
  const registration = await navigator.serviceWorker.getRegistration('/')
  const subscription = await registration?.pushManager.getSubscription()
  return subscription
    ? { subscription, id: await deviceId(subscription) }
    : null
}
type Device = Awaited<ReturnType<typeof currentDevice>>
function PushSettings({
  report,
  demo,
  refresh,
}: {
  report: Report
  demo: boolean
  refresh: () => void
}) {
  const [device, setDevice] = useState<Device>()
  const [error, setError] = useState('')
  const [busy, wait] = useState(false)
  const [confirm, ask] = useState(false)
  const supported =
    window.isSecureContext &&
    'Notification' in window &&
    'serviceWorker' in navigator &&
    'PushManager' in window
  const available = report.channels.push && !!report.public_key
  const own = !!device && report.device_ids.includes(device.id)

  useEffect(() => {
    if (demo || !supported) return
    let mounted = true
    currentDevice()
      .then((value) => {
        if (mounted) setDevice(value)
      })
      .catch(() => {
        if (mounted)
          setError('Der Browser konnte den Abostatus nicht ermitteln.')
      })
    return () => {
      mounted = false
    }
  }, [demo, supported])

  async function change(action: 'subscribe' | 'remove' | 'all') {
    if (busy || demo) return
    setError('')
    wait(true)
    try {
      if (action === 'subscribe') {
        if (!supported || !available || !report.public_key) return
        if ((await Notification.requestPermission()) !== 'granted')
          throw new Error(
            'Erlaube Benachrichtigungen in den Website-Einstellungen dieses Browsers.',
          )
        await navigator.serviceWorker.register('/sw.js', {
          scope: '/',
          updateViaCache: 'none',
        })
        const worker = await navigator.serviceWorker.ready
        const base64 = report.public_key.replace(/-/g, '+').replace(/_/g, '/')
        const key = Uint8Array.from(atob(base64), (c) => c.charCodeAt(0))
        const subscription = await worker.pushManager.subscribe({
          userVisibleOnly: true,
          applicationServerKey: key,
        })
        try {
          await api('push', subscription.toJSON())
        } catch (e) {
          await subscription.unsubscribe()
          throw e
        }
      } else {
        if (action === 'all') await api('push/all', {}, 'DELETE')
        else if (own && device)
          await api(
            'push',
            { endpoint: device.subscription.endpoint },
            'DELETE',
          )
        if (device && (own || action === 'remove'))
          await device.subscription.unsubscribe()
      }
    } catch (e) {
      setError(
        e instanceof DOMException
          ? 'Web Push ist im Browser nicht verfügbar. Prüfe die Website-Berechtigungen und deine Verbindung.'
          : messages(e),
      )
    } finally {
      if (supported)
        await currentDevice()
          .then(setDevice)
          .catch(() => setDevice(undefined))
      wait(false)
      ask(false)
      refresh()
    }
  }
  return (
    <section className="box stack alert-settings">
      <div className="between">
        <h2>Meine Geräte</h2>
        <span className="alarm-meta">{report.devices} registriert</span>
      </div>
      {demo ? (
        <p>
          In der Demo ist Web Push deaktiviert. Es werden keine
          Benachrichtigungen verschickt.
        </p>
      ) : (
        <>
          {!available && <p>Web Push ist am Hive nicht eingerichtet.</p>}
          {!supported && (
            <p>
              Dieser Browser unterstützt hier kein Web Push. Nutze HTTPS und
              einen kompatiblen Browser.
            </p>
          )}
          {available && supported && !device && (
            <p>
              Neue Alarme erscheinen auf diesem Gerät auch nach der Abmeldung.
              Aktiviere Web Push nur auf deinem persönlichen Gerät.
            </p>
          )}
          {available && supported && device === null && (
            <Button disabled={busy} onClick={() => change('subscribe')}>
              <BellRing size={15} />
              Web Push aktivieren
            </Button>
          )}
          {device && (
            <>
              <p>
                {own
                  ? 'Dieses Gerät ist registriert. Die Benachrichtigungen bleiben nach der Abmeldung aktiv.'
                  : 'Dieser Browser hat ein anderes oder abgelaufenes Abo. Entferne es nur, wenn du es nicht mehr benötigst.'}
              </p>
              <Button
                disabled={busy}
                variant="secondary"
                onClick={() => change('remove')}
              >
                {own ? 'Web Push deaktivieren' : 'Lokales Abo entfernen'}
              </Button>
            </>
          )}
          {report.devices > 0 && (
            <Button disabled={busy} variant="ghost" onClick={() => ask(true)}>
              Alle meine Geräte entfernen
            </Button>
          )}
          {error && <p role="alert">{error}</p>}
          {confirm && (
            <Modal title="Geräte entfernen" close={() => !busy && ask(false)}>
              <p>Web Push für alle Geräte deines Kontos beenden?</p>
              <Button
                disabled={busy}
                variant="destructive"
                onClick={() => change('all')}
              >
                Alle entfernen
              </Button>
            </Modal>
          )}
        </>
      )}
      <details>
        <summary>Auf dem Smartphone installieren</summary>
        <p>
          Auf dem iPhone oder iPad in Safari über „Teilen“ zum Home-Bildschirm
          hinzufügen. Auf Android im Browsermenü „App installieren“ wählen.
          Öffne anschließend die App und aktiviere Web Push unter Alarme.
        </p>
      </details>
    </section>
  )
}

function ChannelStatus({
  report,
  admin,
  demo,
  refresh,
}: { report: Report } & Omit<Props, 'version'>) {
  const [confirm, ask] = useState(false)
  const [busy, wait] = useState(false)
  const [error, setError] = useState('')
  const [sent, show] = useState(false)
  const enabled = Object.values(report.channels).some(Boolean)
  async function send() {
    if (!admin || demo || busy || !enabled) return
    wait(true)
    setError('')
    show(false)
    try {
      await api('alerts/test', {})
      ask(false)
      show(true)
      refresh()
    } catch (e) {
      setError(messages(e))
    } finally {
      wait(false)
    }
  }
  return (
    <section className="box stack alert-settings">
      <h2>Benachrichtigungskanäle</h2>
      <ul>
        {(Object.keys(channels) as Channel[]).map((key) => {
          const [label, Icon] = channels[key]
          const active = report.channels[key]
          return (
            <li key={key} className="between">
              <span className="row">
                <Icon size={16} />
                {label}
              </span>
              <span className={active ? 'channel-on' : 'alarm-meta'}>
                {active ? (
                  <>
                    <Check size={14} />
                    Aktiv
                  </>
                ) : (
                  'Aus'
                )}
              </span>
            </li>
          )
        })}
      </ul>
      {admin ? (
        <a
          href="#settings?tab=integrations"
          className="text-[13px] text-[#ffba43] hover:underline"
        >
          Kanäle einrichten →
        </a>
      ) : (
        <p>Der Hive verwaltet die Kanäle über die Serverkonfiguration.</p>
      )}
      {admin && (
        <Button
          disabled={!enabled || demo || busy}
          variant="secondary"
          onClick={() => {
            ask(true)
            setError('')
          }}
        >
          <Send size={15} />
          Testalarm senden
        </Button>
      )}
      {sent && (
        <p role="status">
          Testalarm angefordert. Der Verlauf zeigt den Versandstatus.
        </p>
      )}
      {confirm && (
        <Modal title="Testalarm senden" close={() => !busy && ask(false)}>
          <p>
            Der Hive sendet einen Testalarm an alle konfigurierten Empfänger der
            aktiven Kanäle.
          </p>
          {error && <p role="alert">{error}</p>}
          <Button disabled={busy} onClick={send}>
            Jetzt senden
          </Button>
        </Modal>
      )}
    </section>
  )
}

export function Alerts({ admin, demo, version, refresh }: Props) {
  const [report, setReport] = useState<Report>()
  const [error, setError] = useState('')
  useEffect(() => {
    let active = true
    api<Report>('alerts')
      .then((r) => {
        if (active) {
          setReport(r)
          setError('')
        }
      })
      .catch((e) => {
        if (active) setError(messages(e))
      })
    return () => {
      active = false
    }
  }, [version])
  return (
    <div className="stack">
      {error && <p role="alert">{error}</p>}
      {!report && !error && <p>Alarme werden geladen …</p>}
      {report && (
        <div className="alert-layout">
          <AlarmHistory items={report.items} />
          <div className="stack">
            <ChannelStatus
              report={report}
              admin={admin}
              demo={demo}
              refresh={refresh}
            />
            <PushSettings report={report} demo={demo} refresh={refresh} />
            <details className="box alert-info">
              <summary>Alarmregeln und Rechte</summary>
              <p>
                Der Hive bündelt interne Kontakte derselben Quelle pro Sensor,
                Dienst und Ereignistyp für 60 Sekunden. Bei bekannten Scannern
                zählen nur Anmeldeversuche, Befehle, Downloads und Warnungen.
              </p>
              <p>
                Nach zwei Minuten ohne Signal gilt ein Sensor als offline. Der
                Hive meldet auch Ausfälle der Logübertragung.
              </p>
              <p>
                Analysten und Administratoren prüfen Alarme und verwalten eigene
                Geräte. Nur Administratoren dürfen Testalarme senden.
              </p>
            </details>
          </div>
        </div>
      )}
    </div>
  )
}
