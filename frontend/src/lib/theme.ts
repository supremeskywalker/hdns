export function preferredTheme(): 'light' | 'dark' {
  try {
    const stored = localStorage.getItem('hdns-theme')
    if (stored === 'light' || stored === 'dark') return stored
    return matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'
  } catch {
    return 'light'
  }
}
