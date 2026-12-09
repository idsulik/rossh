// router.tsx is a minimal in-memory router: a desktop app has no URL bar, so
// a page name plus optional parameters is all the navigation it needs.

import { createContext, useCallback, useContext, useMemo, useState } from "react";
import type { ReactNode } from "react";

export type Page = "overview" | "rotate" | "grant" | "audit" | "history" | "hosts" | "settings";

export interface Route {
  page: Page;
  /** Rotate: private key path to preselect. */
  keyPath?: string;
  /** History or Rotate: job to show. */
  jobId?: string;
  /** Rotate: host to preselect instead of every host that trusts the key. Grant: host to preselect. */
  hostId?: string;
}

interface RouterState {
  route: Route;
  navigate: (to: Route) => void;
}

const RouterContext = createContext<RouterState | null>(null);

export function RouterProvider({ children }: { children: ReactNode }) {
  const [route, setRoute] = useState<Route>({ page: "overview" });
  const navigate = useCallback((to: Route) => setRoute(to), []);
  const value = useMemo(() => ({ route, navigate }), [route, navigate]);
  return <RouterContext.Provider value={value}>{children}</RouterContext.Provider>;
}

export function useRouter(): RouterState {
  const ctx = useContext(RouterContext);
  if (!ctx) throw new Error("useRouter must be used inside RouterProvider");
  return ctx;
}
