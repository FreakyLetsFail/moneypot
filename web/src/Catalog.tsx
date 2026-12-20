import { useRef, type ReactNode } from 'react'
import * as Dialog from '@radix-ui/react-dialog'
import {
  ArrowRight,
  ArrowUpRight,
  Globe,
  Info,
  MonitorCog,
  Network,
  ShieldCheck,
  Terminal,
  X,
  type LucideIcon,
} from 'lucide-react'
import { Button } from './components/ui/button'
import { kindLabel, type EventRow } from './types'
import { profiles, type Service } from './ports'
import './catalog.css'

type Source = {
  name: string
  title: string
  icon: LucideIcon
  summary: string
  note: string
  docs: string
  ports?: [Service, string][]
}

const sources: Record<string, Source> = {
  cowrie: {
    name: 'Cowrie',
    title: 'Fernzugriff',
    icon: Terminal,
    summary:
      'Cowrie simuliert einen Server mit SSH und Telnet. Bei jeder Verbindung sieht der Sensor die Quell-IP, die auch zu einem Proxy gehören kann.',
    ports: [
      ['SSH', 'Verbindungen und Anmeldeversuche'],
      ['Telnet', 'Verbindungen und Anmeldeversuche'],
    ],
    note: 'Cowrie weist in beiden Profilen Anmeldungen ab. SFTP und SSH-Weiterleitung sind deaktiviert.',
    docs: 'https://docs.cowrie.org/en/latest/OUTPUT.html',
  },
  opencanary: {
    name: 'OpenCanary',
    title: 'Weboberfläche und Datenbanken',
    icon: MonitorCog,
    summary:
      'OpenCanary simuliert die Anmeldung an einem Netzwerkspeicher und zwei Datenbankdienste.',
    ports: [
      ['HTTP', 'Webanfragen und Anmeldeversuche'],
      ['MySQL', 'Verbindungen und Anmeldeversuche'],
      ['Redis', 'Befehlsereignisse ohne Befehlsinhalt'],
    ],
    note: 'Ein Seitenaufruf kann durch eine Weiterleitung zwei Meldungen auslösen. Bei Redis kann eine reine TCP-Verbindung unbemerkt bleiben.',
    docs: 'https://opencanary.readthedocs.io/en/latest/',
  },
  windows: {
    name: 'Windows AD',
    title: 'Sicherheitsprotokoll',
    icon: ShieldCheck,
    summary:
      'Das Windows-Sicherheitsprotokoll meldet Anmeldefehler (4625), Kontosperren (4740) und Fehler bei der Kerberos-Vorauthentifizierung (4771).',
    note: 'Für die Zuordnung braucht der Sensor die IP des Clients. Bei einer Kontosperre muss diese Adresse im Export ergänzt sein.',
    docs: 'https://learn.microsoft.com/de-de/windows-server/identity/ad-ds/plan/security-best-practices/advanced-audit-policy-configuration',
  },
  zeek: {
    name: 'Zeek DNS',
    title: 'Namensauflösung',
    icon: Globe,
    summary:
      'Der Sensor liest das DNS-Protokoll von Zeek und meldet Anfragen nach konfigurierten Ködernamen.',
    note: 'Eine DNS-Abfrage kann einer Verbindung vorausgehen. Sie belegt für sich allein keinen Zugriff auf den Dienst.',
    docs: 'https://docs.zeek.org/en/current/reference/logs/dns.html',
  },
  suricata: {
    name: 'Suricata EVE',
    title: 'Netzwerkwarnungen',
    icon: Network,
    summary:
      'Suricata prüft Netzwerkverkehr anhand von Regeln. Der Sensor übernimmt Warnungen aus dem EVE-Protokoll.',
    note: 'Gleiche Quell-IP und Uhrzeit mit dem ursprünglichen EVE-Eintrag ab, um die ausgelöste Regel zu prüfen.',
    docs: 'https://docs.suricata.io/en/latest/output/eve/eve-json-format.html',
  },
}

const signals: Record<string, [string, string]> = {
  'ad-login': ['Windows', 'Anmeldefehler (4625)'],
  'ad-lockout': ['Windows', 'Kontosperre (4740)'],
  'ad-kerberos': ['Kerberos', 'Fehler bei der Vorauthentifizierung (4771)'],
  'dns-canary': ['DNS', 'Ködername abgefragt'],
  ids: ['IDS', 'Netzwerkwarnung'],
}

export const eventSource = (id: string) =>
  Object.hasOwn(sources, id) ? sources[id] : undefined
export const sourceOptions = Object.entries(sources).map(([id, s]) => [
  id,
  s.name,
])
export const serviceLabel = (service: string) =>
  Object.hasOwn(signals, service) ? signals[service][0] : service.toUpperCase()
export const signalTitle = (service: string) =>
  Object.hasOwn(signals, service) ? signals[service][1] : null
export const eventLabel = (event: EventRow) =>
  signalTitle(event.service) ?? kindLabel[event.kind]

function Documentation({ source }: { source: Source }) {
  return (
    <a
      className="catalog-doc"
      href={source.docs}
      target="_blank"
      rel="noopener noreferrer"
      aria-label={source.name + ' · Dokumentation in neuem Tab öffnen'}
    >
      Dokumentation <ArrowUpRight size={15} aria-hidden />
    </a>
  )
}

function Details({ source }: { source: Source }) {
  return (
    <>
      <p>{source.summary}</p>
      {source.ports && (
        <ul className="catalog-ports">
          <li aria-hidden="true" className="catalog-port-head">
            <span>Dienst</span>
            <span>Standard</span>
            <span>Hoch</span>
            <span>Ereignisse</span>
          </li>
          {source.ports.map(([name, signal]) => (
            <li key={name}>
              <strong>{name}</strong>
              <code
                aria-label={'Standardport ' + profiles.dedicated[name] + ' TCP'}
              >
                {profiles.dedicated[name]}/tcp
              </code>
              <code aria-label={'Hohes Profil ' + profiles.high[name] + ' TCP'}>
                {profiles.high[name]}/tcp
              </code>
              <span>{signal}</span>
            </li>
          ))}
        </ul>
      )}
      <p className="catalog-note">{source.note}</p>
    </>
  )
}

function Heading({
  source,
  children,
}: {
  source: Source
  children: ReactNode
}) {
  return (
    <div className="catalog-heading">
      <i>
        <source.icon size={21} aria-hidden />
      </i>
      <div>
        {children}
        <span>{source.title}</span>
      </div>
    </div>
  )
}

function Card({ id }: { id: string }) {
  const source = sources[id]
  const Title = source.ports ? 'h2' : 'h3'
  return (
    <article className={'box catalog-card' + (source.ports ? '' : ' passive')}>
      <Heading source={source}>
        <Title>{source.name}</Title>
      </Heading>
      <Details source={source} />
      <div className="catalog-actions">
        <a
          href={'#events?source=' + id}
          aria-label={'Ereignisse von ' + source.name}
        >
          Ereignisse <ArrowRight size={15} aria-hidden />
        </a>
        <Documentation source={source} />
      </div>
    </article>
  )
}

export function Catalog() {
  return (
    <div className="catalog">
      <p>
        Die beiden Köder simulieren fünf Dienste im internen Netz. Der Hive
        erhält die Quell-IP, den Zeitpunkt, den Dienst, den Port und die Art des
        Kontakts. Der Sensor überträgt weder Passwörter noch Befehlsinhalte.
        Neue Installationen verwenden <code>dedicated</code> für Standardports.
        Das Profil <code>high</code> weicht bei SSH, Telnet und HTTP auf hohe
        Ports aus.
      </p>
      <div className="catalog-grid">
        <Card id="cowrie" />
        <Card id="opencanary" />
      </div>
      <section aria-labelledby="passive-heading">
        <h2 id="passive-heading">Passive Datenquellen</h2>
        <p>
          Diese optionalen Integrationen lesen vorhandene Protokolle. Sie öffnen
          keine Köderports. Eine Warnung kann auch ohne Kontakt zu einem
          Honeypot entstehen.
        </p>
        <div className="catalog-grid">
          <Card id="windows" />
          <Card id="zeek" />
          <Card id="suricata" />
        </div>
      </section>
    </div>
  )
}

// Keep the information dialog beside its trigger when the table has room.
// On small screens and in nested dialogs it opens as a centered sheet.
export function SourceInfo({ id }: { id: string }) {
  const trigger = useRef<HTMLButtonElement>(null)
  const source = eventSource(id)
  if (!source) return <span>{id}</span>
  function place(node: HTMLDivElement | null) {
    const button = trigger.current
    if (!node || !button || button.closest('[role="dialog"]')) return
    const fit = () => {
      const rect = button.getBoundingClientRect()
      const left = rect.left - 14 - node.offsetWidth
      if (innerWidth < 760 || left < 16) {
        node.style.removeProperty('left')
        node.style.removeProperty('top')
        node.style.removeProperty('transform')
        return
      }
      const top = Math.max(
        16,
        Math.min(
          innerHeight - node.offsetHeight - 16,
          rect.top + (rect.height - node.offsetHeight) / 2,
        ),
      )
      Object.assign(node.style, {
        left: left + 'px',
        top: top + 'px',
        transform: 'none',
      })
    }
    fit()
    window.addEventListener('resize', fit)
    return () => window.removeEventListener('resize', fit)
  }
  return (
    <span className="source-info" onClick={(e) => e.stopPropagation()}>
      <Dialog.Root>
        <Dialog.Trigger
          ref={trigger}
          className="source-trigger"
          aria-label={'Informationen zu ' + source.name}
        >
          {source.name}
          <Info size={14} aria-hidden />
        </Dialog.Trigger>
        <Dialog.Portal>
          <Dialog.Overlay className="catalog-veil" />
          <Dialog.Content
            ref={place}
            className={'box catalog-pop' + (source.ports ? '' : ' passive')}
            aria-describedby={undefined}
          >
            <div className="between">
              <Heading source={source}>
                <Dialog.Title>{source.name}</Dialog.Title>
              </Heading>
              <Dialog.Close asChild>
                <Button
                  variant="ghost"
                  size="icon"
                  aria-label="Informationen schließen"
                >
                  <X size={18} />
                </Button>
              </Dialog.Close>
            </div>
            <strong className="source-category">
              {source.ports ? 'Honeypot' : 'Passive Datenquelle'}
            </strong>
            <Details source={source} />
            <Documentation source={source} />
          </Dialog.Content>
        </Dialog.Portal>
      </Dialog.Root>
    </span>
  )
}
