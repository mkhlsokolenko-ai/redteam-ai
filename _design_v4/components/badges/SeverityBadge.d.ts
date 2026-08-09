/** Пилюля severity находки: critical / high / medium / low. dotOnly — цветная точка 8px для строк-списков. */
export interface SeverityBadgeProps {
  level: "critical" | "high" | "medium" | "low";
  /** Число перед лейблом (для сводки: "2 critical"). */
  count?: number;
  /** Только точка 8px. */
  dotOnly?: boolean;
  style?: React.CSSProperties;
}
export declare function SeverityBadge(props: SeverityBadgeProps): JSX.Element;
