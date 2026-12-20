// Adapted from the shadcn/ui button (MIT).
import { type ComponentProps } from 'react'
import { Slot } from '@radix-ui/react-slot'
import { cva, type VariantProps } from 'class-variance-authority'
import { twMerge } from 'tailwind-merge'
import { clsx } from 'clsx'

const styles = cva(
  'inline-flex items-center justify-center gap-2 rounded-lg text-[13px] font-medium whitespace-nowrap transition-colors disabled:opacity-50 disabled:pointer-events-none',
  {
    variants: {
      variant: {
        default: 'bg-[#ffba43] text-[#191207] hover:bg-[#ffca72]',
        secondary:
          'bg-[#191c21] text-[#dfe1e6] border border-[#31363e] hover:bg-[#23272e]',
        ghost: 'text-[#aeb4bf] hover:text-white hover:bg-white/5',
        destructive:
          'text-[#ff948b] border border-[#6e3632] hover:bg-[#48211d]',
      },
      size: { default: 'px-3.5 h-9', sm: 'px-3 h-8', icon: 'h-9 w-9' },
    },
    defaultVariants: { variant: 'default', size: 'default' },
  },
)
export function Button({
  className,
  variant,
  size,
  asChild = false,
  ...props
}: ComponentProps<'button'> &
  VariantProps<typeof styles> & { asChild?: boolean }) {
  const Comp = asChild ? Slot : 'button'
  return (
    <Comp
      className={twMerge(clsx(styles({ variant, size }), className))}
      {...props}
    />
  )
}
