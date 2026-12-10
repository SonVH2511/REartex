import type { ReactNode } from "react";

import { DesktopOverlayTitlebar } from "@/components/desktop-window-controls";

export default function AuthLayout({ children }: { readonly children: ReactNode }) {
  return (
    <>
      <DesktopOverlayTitlebar />
      {children}
    </>
  );
}
