import React from "react";
import ReactDOM from "react-dom/client";
import App from "./App";
import "./index.css";

let theme: string | null = null;
try { theme = localStorage.getItem("pp-theme"); } catch { /* storage disabled */ }
document.documentElement.dataset.theme = theme === "dark" || theme === "light"
  ? theme : window.matchMedia?.("(prefers-color-scheme: dark)").matches ? "dark" : "light";

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);
