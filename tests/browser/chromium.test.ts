import { chromium } from "playwright";
import { browserTests } from "./suite.js";

browserTests(chromium);
