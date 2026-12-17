export const errorMessage = (error: unknown, fallback: string) => {
  if (error instanceof Error && error.message) return error.message;
  if (typeof error === 'string' && error) return error;
  return fallback;
};
export const loadRuleFile = async (file: File | undefined, setText: (value: string) => void, setName: (value: string) => void) => {
  if (!file) return;
  setText(await file.text());
  setName(file.name);
};

export const parseCustomHeaders = (input: string): { [key: string]: string } => {
  const out: { [key: string]: string } = {};
  for (const rawLine of input.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const idx = line.indexOf(':');
    if (idx <= 0) continue;
    const name = line.slice(0, idx).trim();
    const value = line.slice(idx + 1).trim();
    if (!name || !value) continue;
    out[name] = value;
  }
  return out;
};

// Real-time Wails Event Listeners
