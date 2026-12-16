// SPDX-License-Identifier: GPL-2.0-only
interface KmiSelectProps {
  options: string[];
  value: string;
  onChange: (kmi: string) => void;
  disabled: boolean;
}

export function KmiSelect({ options, value, onChange, disabled }: KmiSelectProps) {
  return (
    <select className="select-pill" aria-label="KMI" disabled={disabled}
      value={value} onChange={(e) => onChange(e.target.value)}>
      {options.map((kmi) => <option key={kmi} value={kmi}>{kmi}</option>)}
    </select>
  );
}
