import { Toaster as SonnerToaster } from 'sonner';

export function Toaster() {
  return (
    <SonnerToaster
      position="bottom-center"
      theme="dark"
      duration={2400}
      toastOptions={{
        classNames: {
          toast:
            '!rounded-[11px] !border !border-white/16 !bg-surface-toast/96 !px-3 !py-2 !text-[12px] !text-white !shadow-[0_12px_30px_rgba(0,0,0,0.55)]',
          title: '!text-[12px] !font-medium !text-white',
          description: '!text-[11px] !text-white/65'
        }
      }}
    />
  );
}
