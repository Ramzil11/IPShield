/// <reference types="vite/client" />

import type { IpShieldBridge } from '@shared/types';

declare global {
  interface Window {
    ipshield: IpShieldBridge;
  }
}
