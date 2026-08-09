/** Прогресс-бар скана: акцентная полоса + процент в mono + ETA. Прогресс вместо спиннеров — всегда с реальными стадиями рядом. */
export interface ProgressBarProps {
  /** 0–100 */
  value: number;
  /** Оценка времени, например "~40 сек". */
  eta?: string;
  style?: React.CSSProperties;
}
export declare function ProgressBar(props: ProgressBarProps): JSX.Element;
