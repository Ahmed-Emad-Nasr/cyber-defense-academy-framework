/** @jsxImportSource preact */
/* Instructor console entry: this bundle is encrypted at build time (scripts/instructor-lock.ts) and only decrypted
   in the browser after the instructor password. It renders into its own element with its own Preact copy. */
import { render } from "preact";
import { InstructorTools } from "../islands/InstructorTools.tsx";
(window as any).CDA_INSTRUCTOR = {
  mount(el: HTMLElement, props: any) { render(<InstructorTools {...props} />, el); return { update: (p: any) => render(<InstructorTools {...p} />, el), unmount: () => render(null, el) }; },
};
