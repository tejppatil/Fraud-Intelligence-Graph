/** cytoscape-fcose ships no type declarations. It registers a layout as a
 *  cytoscape extension; its options are passed through as LayoutOptions. */
declare module "cytoscape-fcose" {
  import type { Ext } from "cytoscape";
  const fcose: Ext;
  export default fcose;
}
