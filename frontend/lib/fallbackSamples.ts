import type { Sample } from "@/lib/types";

export const fallbackSamples: Sample[] = [
  {
    id: "benign-newsletter",
    label: "Benign IT notice",
    description: "Normal internal notification with passing authentication.",
    request: {
      headers:
        "From: IT Helpdesk <it@example.com>\nReply-To: IT Helpdesk <it@example.com>\nAuthentication-Results: mx.example.com; spf=pass smtp.mailfrom=example.com; dkim=pass header.d=example.com; dmarc=pass header.from=example.com",
      sender: "IT Helpdesk <it@example.com>",
      reply_to: "IT Helpdesk <it@example.com>",
      subject: "Scheduled maintenance notice",
      body: "Reminder: payroll systems will be unavailable Saturday from 10:00 to 11:00.",
      urls: ["https://intranet.example.com/status"],
    },
  },
  {
    id: "credential-phish",
    label: "Credential phishing attempt",
    description: "Urgent password reset with mismatch, auth failure, and suspicious URLs.",
    request: {
      headers:
        "From: Microsoft Security <security@micros0ft-login.com>\nReply-To: Support <resetdesk@gmail.com>\nAuthentication-Results: mx.example.com; spf=fail smtp.mailfrom=micros0ft-login.com; dkim=fail header.d=micros0ft-login.com; dmarc=fail header.from=micros0ft-login.com",
      sender: "Microsoft Security <security@micros0ft-login.com>",
      reply_to: "Support <resetdesk@gmail.com>",
      subject: "URGENT: verify your password immediately",
      body: "Your mailbox access will be suspended today. Open the secure portal and verify your password to avoid account termination: http://192.168.1.20/login",
      urls: ["http://192.168.1.20/login", "https://bit.ly/reset-mailbox"],
    },
  },
];
