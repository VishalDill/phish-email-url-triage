import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, test, vi } from "vitest";

import { TriageApp } from "@/components/TriageApp";

const samplesResponse = [
  {
    id: "credential-phish",
    label: "Credential phishing attempt",
    description: "Suspicious sample",
    request: {
      headers: "Authentication-Results: mx; spf=fail; dkim=fail; dmarc=fail",
      sender: "Security <security@micros0ft-login.com>",
      reply_to: "Help <help@gmail.com>",
      subject: "URGENT password reset",
      body: "Verify your password immediately at http://192.168.1.20/login",
      urls: ["http://192.168.1.20/login"],
    },
  },
];

const analysisResponse = {
  score: 85,
  verdict: "likely phishing",
  findings: [
    {
      id: "raw_ip_url",
      title: "URL uses a raw IP address",
      severity: "high",
      weight: 20,
      evidence: "192.168.1.20",
      explanation: "Legitimate login flows rarely ask users to authenticate on raw IP address URLs.",
    },
  ],
  indicators: {
    urls: ["http://192.168.1.20/login"],
    domains: ["192.168.1.20"],
    email_addresses: ["security@micros0ft-login.com"],
    auth_results: { spf: "fail" },
    keywords: ["password"],
  },
  recommended_steps: ["Report the message to your security or IT team and preserve the full headers."],
  score_breakdown: {
    base_score: 0,
    total_weight: 85,
    capped_score: 85,
    verdict_thresholds: { "low risk": "0-29", suspicious: "30-69", "likely phishing": "70-100" },
  },
};

describe("TriageApp", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) => {
        if (url.endsWith("/api/samples")) {
          return Response.json(samplesResponse);
        }
        return Response.json(analysisResponse);
      }),
    );
  });

  test("renders the form", async () => {
    render(<TriageApp />);
    expect(screen.getByRole("heading", { name: "Phishing Email & URL Triage" })).toBeInTheDocument();
    expect(screen.getByLabelText("Headers")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Analyze" })).toBeDisabled();
    expect(await screen.findByRole("button", { name: "Credential phishing attempt" })).toBeInTheDocument();
  });

  test("sample data can populate fields", async () => {
    const user = userEvent.setup();
    render(<TriageApp />);
    await user.click(await screen.findByRole("button", { name: "Credential phishing attempt" }));
    expect(screen.getByLabelText("Subject")).toHaveValue("URGENT password reset");
    expect(screen.getByLabelText("URLs")).toHaveValue("http://192.168.1.20/login");
  });

  test("analysis response renders score, verdict, findings, and recommendations", async () => {
    const user = userEvent.setup();
    render(<TriageApp />);
    await user.type(screen.getByLabelText("Body"), "Verify your password at http://192.168.1.20/login");
    await user.click(screen.getByRole("button", { name: "Analyze" }));
    await waitFor(() => expect(screen.getByText("85")).toBeInTheDocument());
    expect(screen.getByText("likely phishing")).toBeInTheDocument();
    expect(screen.getByText("URL uses a raw IP address")).toBeInTheDocument();
    expect(screen.getByText("Report the message to your security or IT team and preserve the full headers.")).toBeInTheDocument();
  });
});
