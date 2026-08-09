/** Строка стадии пайплайна (S2): ✓ done / ⟳ active (вращается) / ○ pending. label — стадия («Поиск кандидатов (Гончая)»), meta — счётчик («84 найдено», «61/84»). */
export interface ScanStageProps {
  status: "done" | "active" | "pending";
  label: string;
  /** Правый счётчик/результат стадии. */
  meta?: string;
  style?: React.CSSProperties;
}
export declare function ScanStage(props: ScanStageProps): JSX.Element;
