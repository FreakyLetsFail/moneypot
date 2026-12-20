export type EventRow = {
  id: string
  timestamp: string
  source_ip: string
  port: number
  service: string
  honeypot: 'cowrie' | 'opencanary' | 'windows' | 'zeek' | 'suricata'
  kind: 'connection' | 'login' | 'command' | 'download' | 'request' | 'alert'
  sensor: string // name
}
export type Sensor = {
  zone?: string | null
  name: string
  id: string
  last_seen: string | null
  online: boolean
  revoked: boolean
  count: number
}
export type Snapshot = {
  demo: boolean
  hours: number
  total: number
  sources: number
  high: number // command + download + alert
  sensors: Sensor[] // all sensors
  selected: string // sensor id or empty
  series: { timestamp: string; count: number; sources: number; high: number }[] // 48 equal intervals
  findings: {
    items: Finding[]
    scanners: number
    urgent: number
    count: number
  }
  services: { service: string; count: number }[]
  events: EventRow[] // newest first, max 500
}
export const kindLabel = {
  connection: 'Verbindung',
  login: 'Anmeldeversuch',
  command: 'Befehl',
  download: 'Download',
  request: 'Anfrage',
  alert: 'Warnung',
}
export type Finding = {
  ip: string
  scanner: boolean
  level: number
  reason:
    | 'spread'
    | 'services'
    | 'repeated'
    | 'login'
    | 'command'
    | 'alert'
    | 'download'
    | 'contact'
  start: string
  end: string
  count: number
  total: number
  logins: number
  sensors: string[]
  services: string[]
}
