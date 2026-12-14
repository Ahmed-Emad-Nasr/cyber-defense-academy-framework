// The original tests now check the built site (what actually ships), not the source tree.
// `npm run build` writes dist/; override with SITE_ROOT=path for another build.
const path = require("node:path");
module.exports = process.env.SITE_ROOT ? path.resolve(process.env.SITE_ROOT) : path.join(__dirname, "..", "..", "dist");
