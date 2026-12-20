// Adapted from the shadcn/ui Radix switch (MIT).
import * as Primitive from '@radix-ui/react-switch'
import type { ComponentProps } from 'react'

export function Switch(props: ComponentProps<typeof Primitive.Root>) {
  return (
    <Primitive.Root
      {...props}
      className="inline-flex items-center w-[34px] h-[19px] border border-transparent rounded-full shrink-0 transition-colors bg-[#414853] data-[state=checked]:bg-[#ffba43] disabled:opacity-40"
    >
      <Primitive.Thumb className="block size-[15px] rounded-full bg-[#f7f8fb] transition-transform translate-x-[1px] data-[state=checked]:translate-x-[16px] data-[state=checked]:bg-[#201708]" />
    </Primitive.Root>
  )
}
