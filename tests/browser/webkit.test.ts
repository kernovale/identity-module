import { webkit } from "playwright";
import { browserTests } from "./suite.js";

browserTests(webkit);
