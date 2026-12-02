import { Component, type ReactNode } from "react";

/** Keeps the header, navigation and footer when one page fails to render,
 * for example on report data with an unexpected shape. */
export class ErrorBoundary extends Component<{ children: ReactNode; resetKey: string }, { error: string | null; key: string }> {
  state = { error: null as string | null, key: this.props.resetKey };

  static getDerivedStateFromError(e: unknown) {
    return { error: String(e) };
  }

  static getDerivedStateFromProps(props: { resetKey: string }, state: { error: string | null; key: string }) {
    // A new route gets a fresh try.
    return props.resetKey !== state.key ? { error: null, key: props.resetKey } : null;
  }

  render() {
    if (this.state.error) {
      return <p role="alert">This page could not be shown ({this.state.error}). The other pages may still work.</p>;
    }
    return this.props.children;
  }
}
