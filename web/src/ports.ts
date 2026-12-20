export const profiles = {
  dedicated: { SSH: 22, Telnet: 23, HTTP: 80, MySQL: 3306, Redis: 6379 },
  high: { SSH: 2222, Telnet: 2223, HTTP: 8080, MySQL: 3306, Redis: 6379 },
} as const

export type Profile = keyof typeof profiles
export type Service = keyof typeof profiles.dedicated

export function validReceiverPort(port: number) {
  return (
    port === 443 ||
    (Number.isInteger(port) &&
      port >= 1024 &&
      port <= 65535 &&
      port !== 2019 &&
      port !== 8421)
  )
}

export function validLocalIP(ip: string, loopback: boolean) {
  const local = /^(?:10\.|172\.(?:1[6-9]|2[0-9]|3[01])\.|192\.168\.)/.test(ip)
  const octets = ip.split('.')
  return (
    (local || (loopback && ip.startsWith('127.'))) &&
    octets.length === 4 &&
    octets.every((v) => /^(0|[1-9][0-9]{0,2})$/.test(v) && Number(v) <= 255)
  )
}

export function validManagementPort(port: number, separateIP: boolean) {
  return (
    (port === 22 && separateIP) ||
    (Number.isInteger(port) &&
      port >= 1024 &&
      port <= 65535 &&
      port !== profiles.dedicated.MySQL &&
      port !== profiles.dedicated.Redis)
  )
}
