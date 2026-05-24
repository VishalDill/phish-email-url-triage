import type { Config } from "tailwindcss";

const config: Config = {
  content: ["./app/**/*.{ts,tsx}", "./components/**/*.{ts,tsx}", "./lib/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        ink: "#17202a",
        paper: "#f7f6f1",
        panel: "#ffffff",
        line: "#d8d5cc",
        moss: "#3d6653",
        rust: "#b84a2f",
        amber: "#b7791f",
      },
      boxShadow: {
        soft: "0 18px 50px rgba(23, 32, 42, 0.10)",
      },
    },
  },
  plugins: [],
};

export default config;
