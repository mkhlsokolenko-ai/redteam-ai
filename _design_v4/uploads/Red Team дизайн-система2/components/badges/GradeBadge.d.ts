/** Grade репозитория A–F — якорь ценности («у тебя C, вот почему»). Квадрат в mono с цветом по шкале severity. */
export interface GradeBadgeProps {
  grade: "A" | "B" | "C" | "D" | "E" | "F";
  /** Сторона квадрата, px. По умолчанию 32. */
  size?: number;
  style?: React.CSSProperties;
}
export declare function GradeBadge(props: GradeBadgeProps): JSX.Element;
