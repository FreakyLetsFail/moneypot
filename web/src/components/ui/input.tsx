// Adapted from the shadcn/ui input (MIT).
import type { ComponentProps } from 'react'

export function Input(props: ComponentProps<'input'>) {
  return (
    <input
      data-slot="input"
      className="w-full min-w-0 bg-transparent outline-none placeholder:text-[#78808d] disabled:opacity-50"
      {...props}
    />
  )
}
