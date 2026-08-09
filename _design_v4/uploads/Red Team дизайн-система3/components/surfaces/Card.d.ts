/** Панель/карточка тёмной темы: bg-1 + hairline-граница + radius-l. raised — bg-2 и заметная тень (модалки, поповеры). */
export interface CardProps {
  raised?: boolean;
  /** Внутренний отступ, px. По умолчанию 20. */
  pad?: number;
  style?: React.CSSProperties;
  children?: React.ReactNode;
}
export declare function Card(props: CardProps): JSX.Element;
