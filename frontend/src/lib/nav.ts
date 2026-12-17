export type ActiveTab = 'dashboard' | 'scanner' | 'analyzer' | 'subdomains' | 'fuzzer' | 'tls' | 'dns' | 'ip' | 'history' | 'assetTree' | 'playbook' | 'workspaces' | 'schedules' | 'import' | 'inspector' | 'about' | 'cvefeed';
export type GuideLang = 'en' | 'my';

export type NavGroup = 'dashboard' | 'network' | 'web' | 'assessment' | 'reports' | 'settings';

export const NAV_GROUPS: Record<NavGroup, { label: string; tabs: { id: ActiveTab; label: string }[] }> = {
  dashboard: { label: 'Dashboard', tabs: [{ id: 'dashboard', label: 'Dashboard' }] },
  network: { label: 'Network Intelligence', tabs: [
    { id: 'subdomains', label: 'Subdomains' },
    { id: 'fuzzer', label: 'Path Fuzzer' },
    { id: 'tls', label: 'TLS' },
    { id: 'dns', label: 'DNS' },
    { id: 'ip', label: 'IP Info' },
  ] },
  web: { label: 'Web Security', tabs: [
    { id: 'analyzer', label: 'Web Audit' },
    { id: 'inspector', label: 'Inspector' },
  ] },
  assessment: { label: 'Assessment', tabs: [
    { id: 'scanner', label: 'Ports' },
    { id: 'cvefeed', label: 'CVE Feed' },
  ] },
  reports: { label: 'Reports & History', tabs: [
    { id: 'history', label: 'History' },
    { id: 'assetTree', label: 'Asset Tree' },
    { id: 'playbook', label: 'Playbook' },
  ] },
  settings: { label: 'Settings', tabs: [
    { id: 'workspaces', label: 'Workspaces' },
    { id: 'schedules', label: 'Schedules' },
    { id: 'import', label: 'Import' },
    { id: 'about', label: 'About' },
  ] },
};

export const GROUP_ORDER: NavGroup[] = ['dashboard', 'network', 'web', 'assessment', 'reports', 'settings'];

