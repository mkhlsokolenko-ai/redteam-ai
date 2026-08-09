/** Строка находки (S3): severity-точка, заголовок, confidence, файл:строка в mono, теги стандартов, CTA «Показать фикс» (пейвол-крючок). */
export interface FindingRowProps {
  severity: "critical" | "high" | "medium" | "low";
  verdict?: "confirmed" | "uncertain";
  title: string;
  /** Путь file:line в mono. */
  file?: string;
  /** Теги стандартов: ["OWASP A01", "CWE-284"]. */
  tags?: string[];
  /** Однострочное «почему это дыра». */
  teaser?: string;
  /** CTA справа; label по умолчанию «Показать фикс». */
  onFix?: () => void;
  fixLabel?: string;
  onClick?: () => void;
  style?: React.CSSProperties;
}
export declare function FindingRow(props: FindingRowProps): JSX.Element;
