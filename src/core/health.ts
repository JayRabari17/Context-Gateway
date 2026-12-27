export function checkNodeLtsAdvisory(versionStr: string = process.version): {
  current: string;
  advisoryWarning: string | null;
} {
  const cleaned = versionStr.replace(/^v/i, "");
  const parts = cleaned.split(".").map((n) => Number.parseInt(n, 10));
  const major = parts[0] ?? 0;
  const minor = parts[1] ?? 0;
  const patch = parts[2] ?? 0;

  const isLessThan = (tMajor: number, tMinor: number, tPatch: number) => {
    if (major !== tMajor) return major < tMajor;
    if (minor !== tMinor) return minor < tMinor;
    return patch < tPatch;
  };

  if (major < 24) {
    return {
      current: versionStr,
      advisoryWarning: `Node ${versionStr} is below the required Node 24.12.0+ runtime baseline (node:sqlite requires Node 24+).`,
    };
  }
  if (major === 24 && isLessThan(24, 22, 3)) {
    return {
      current: versionStr,
      advisoryWarning: `Node ${versionStr} is older than recommended Node 24 patched LTS baseline (24.22.3+). Upgrade when convenient.`,
    };
  }
  if (major === 26 && isLessThan(26, 13, 1)) {
    return {
      current: versionStr,
      advisoryWarning: `Node ${versionStr} is older than recommended Node 26 patched LTS baseline (26.13.1+).`,
    };
  }
  return { current: versionStr, advisoryWarning: null };
}
