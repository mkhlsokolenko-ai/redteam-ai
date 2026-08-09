/** Confidence-бейдж verdict: confirmed (✓ REAL) или uncertain (⚠ UNCERTAIN). FP не отображаются вовсе. */
export interface ConfidenceBadgeProps {
  verdict: "confirmed" | "uncertain";
  /** Только значок без текста. */
  short?: boolean;
  style?: React.CSSProperties;
}
export declare function ConfidenceBadge(props: ConfidenceBadgeProps): JSX.Element;
