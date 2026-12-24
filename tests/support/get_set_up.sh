# shellcheck shell=bash
# What Get set up gives a client to copy: `get_set_up mavenDistribution "${url}"` prints the lines
# the page's own function of that name writes for these arguments.
get_set_up() {
  node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON --input-type=module --eval '
    import * as given from "./web/src/app/get-set-up/client-settings.ts";
    const [lines, ...of] = process.argv.slice(1);
    console.log(given[lines](...of));
  ' "$@"
}
