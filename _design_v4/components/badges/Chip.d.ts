/** Чип: фильтры находок (Все/Access/Config/Egress/LLM), чипы стеков на лендинге. active — акцентная заливка. */
export interface ChipProps {
  active?: boolean;
  onClick?: () => void;
  children?: React.ReactNode;
  style?: React.CSSProperties;
}
export declare function Chip(props: ChipProps): JSX.Element;
