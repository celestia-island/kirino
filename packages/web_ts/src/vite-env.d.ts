/// Raw-text imports (the generated-binding spelling guard reads the
/// committed `.ts` as text to pin its wire spelling).
declare module "*?raw" {
  const src: string;
  export default src;
}
