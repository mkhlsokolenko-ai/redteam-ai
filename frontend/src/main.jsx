import React from "react";
import { createRoot } from "react-dom/client";
import App from "./App.jsx";
import SupportWidget from "./SupportWidget.jsx";
import { UI } from "./ui.jsx";

createRoot(document.getElementById("root")).render(
  <>
    <App />
    <SupportWidget />
    <UI.ToastHost />
  </>
);
