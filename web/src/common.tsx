import { useState, type ReactNode } from 'react'
import * as Dialog from '@radix-ui/react-dialog'
import { X, Copy, Check, ChevronDown, type LucideIcon } from 'lucide-react'
import { Button } from './components/ui/button'

export type User = { name: string; role: 'admin' | 'analyst' }
export type Session = { user: User | null; demo: boolean; ai: boolean }
export const when = (date: string) =>
  new Date(date).toLocaleString('de-DE', {
    dateStyle: 'short',
    timeStyle: 'medium',
  })
export const number = (n: number) => n.toLocaleString('de-DE')
export const messages = (e: unknown) =>
  e instanceof Error ? e.message : 'Anfrage fehlgeschlagen'
export async function api<T = unknown>(
  path: string,
  body?: unknown,
  method = body ? 'POST' : 'GET',
): Promise<T> {
  const res = await fetch('/api/' + path, {
    method,
    headers: { 'X-Moneypot': '1', 'Content-Type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined,
  })
  const result = await res.json().catch(() => ({}))
  if (!res.ok) {
    if (res.status === 401 && path !== 'login')
      window.dispatchEvent(new Event('session-end'))
    throw new Error(
      result.detail || 'Anfrage fehlgeschlagen (' + res.status + ')',
    )
  }
  return result
}
export function Selector({
  icon: Icon,
  label,
  value,
  options,
  change,
}: {
  icon: LucideIcon
  label: string
  value: string
  options: string[][]
  change: (v: string) => void
}) {
  return (
    <label className="selector">
      <Icon size={16} />
      <span>{options.find(([id]) => id === value)?.[1]}</span>
      <ChevronDown size={14} />
      <select
        aria-label={label}
        value={value}
        onChange={(e) => change(e.target.value)}
      >
        {options.map(([id, text]) => (
          <option key={id} value={id}>
            {text}
          </option>
        ))}
      </select>
    </label>
  )
}
export function Modal({
  title,
  close,
  children,
}: {
  title: string
  close: () => void
  children: ReactNode
}) {
  return (
    <Dialog.Root open onOpenChange={(v) => !v && close()}>
      <Dialog.Portal>
        <Dialog.Overlay className="veil" />
        <Dialog.Content className="modal stack" aria-describedby={undefined}>
          <div className="between">
            <Dialog.Title>{title}</Dialog.Title>
            <Dialog.Close asChild>
              <Button size="icon" variant="ghost" aria-label="Schließen">
                <X size={19} />
              </Button>
            </Dialog.Close>
          </div>
          {children}
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  )
}
export function Token({ value, demo }: { value: string; demo: boolean }) {
  const [copied, set] = useState(false)
  return (
    <>
      <p>
        {demo
          ? 'Demoschlüssel ohne Funktion.'
          : 'Speichere diesen Schlüssel jetzt sicher. Er wird nur einmal angezeigt.'}
      </p>
      <div className="secret">
        <code>{value}</code>
        <Button
          aria-label="Kopieren"
          variant="secondary"
          size="icon"
          onClick={() =>
            navigator.clipboard
              .writeText(value)
              .then(() => set(true))
              .catch(() => set(false))
          }
        >
          {copied ? <Check size={16} /> : <Copy size={16} />}
        </Button>
      </div>
    </>
  )
}
export function Table({
  labels,
  children,
}: {
  labels: string[]
  children: ReactNode
}) {
  return (
    <div className="overflow-x-auto">
      <table className="gridtable">
        <thead>
          <tr>
            {labels.map((l) => (
              <th key={l}>{l}</th>
            ))}
          </tr>
        </thead>
        <tbody>{children}</tbody>
      </table>
    </div>
  )
}
export function NameInput() {
  return (
    <label>
      Name
      <input
        name="name"
        required
        pattern="[a-zA-Z0-9][a-zA-Z0-9_.@\-]{1,47}"
        minLength={2}
        maxLength={48}
        autoComplete="off"
        placeholder="2–48 Zeichen"
      />
    </label>
  )
}
export function PasswordInput({ login = false }: { login?: boolean }) {
  return (
    <label>
      Passwort
      <input
        type="password"
        name="password"
        minLength={12}
        maxLength={256}
        placeholder="Mindestens 12 Zeichen"
        autoComplete={login ? 'current-password' : 'new-password'}
        required
      />
    </label>
  )
}
