/** The Q-Mail server this page came from (or VITE_SERVER when using the dev server). */
export const DEFAULT_SERVER: string =
  import.meta.env.VITE_SERVER || (import.meta.env.DEV ? 'localhost:8000' : window.location.host);
