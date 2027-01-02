import { chromium } from "playwright";
import { browserTests } from "./suite.ts";

browserTests(chromium);
