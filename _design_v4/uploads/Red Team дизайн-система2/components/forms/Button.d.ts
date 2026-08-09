/** Кнопка Red Team AI. Primary — единственный акцент на экране; secondary/ghost — вторичные действия; danger — деструктив. */
export interface ButtonProps {
  /** Вариант: "primary" | "secondary" | "ghost" | "danger". По умолчанию primary. */
  variant?: "primary" | "secondary" | "ghost" | "danger";
  /** Размер: "sm" (28px) | "md" (36px) | "lg" (44px, hero CTA). */
  size?: "sm" | "md" | "lg";
  /** Растянуть на всю ширину. */
  block?: boolean;
  disabled?: boolean;
  style?: React.CSSProperties;
  onClick?: () => void;
  children?: React.ReactNode;
}
export declare function Button(props: ButtonProps): JSX.Element;
