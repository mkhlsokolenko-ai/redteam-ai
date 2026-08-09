/** Текстовое поле на тёмном фоне. mono — для URL/путей (главный сценарий: поле репозитория на лендинге). */
export interface InputProps {
  /** Моноширинный текст ввода (URL, пути). */
  mono?: boolean;
  /** Префикс слева (например "github.com/"). */
  prefix?: React.ReactNode;
  /** Серый хинт под полем. */
  hint?: string;
  /** Текст ошибки (красная граница + подпись). */
  error?: string;
  placeholder?: string;
  value?: string;
  onChange?: (e: any) => void;
  style?: React.CSSProperties;
  wrapStyle?: React.CSSProperties;
}
export declare function Input(props: InputProps): JSX.Element;
