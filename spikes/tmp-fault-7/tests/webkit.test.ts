import { webkit } from "playwright";
import { browserTests } from "./suite.ts";

browserTests(webkit);
