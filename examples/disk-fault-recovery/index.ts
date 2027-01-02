import { defineWorkload } from "falsim";
import compose from "./compose.yaml";
import { SYM } from "./symbols.ts";

export default defineWorkload({ compose, symbols: SYM });
