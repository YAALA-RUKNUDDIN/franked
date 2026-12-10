export const SAMPLE_BEC_SPOOF_HEADERS = `Delivered-To: finance@acme-ops.example
Received: by 2002:a05:6870:112a:b0:211:44a1:1c20 with SMTP id x12csp902184oac;
        Thu, 10 Dec 2026 09:44:12 -0800 (PST)
Received: from mail-relay-49.unverified-vps.net (mail-relay-49.unverified-vps.net. [198.51.100.77])
        by mx.google.com with SMTP id k18-20020a170902d21200b001d2.114.2026.12.10.09.44.08
        for <finance@acme-ops.example>;
        Thu, 10 Dec 2026 09:44:09 -0800 (PST)
Received: from localhost (unknown [203.0.113.42])
        by mail-relay-49.unverified-vps.net (Postfix) with SMTP id 9B41E8021A
        for <finance@acme-ops.example>;
        Thu, 10 Dec 2026 09:37:01 -0800 (PST)
Authentication-Results: mx.google.com;
       spf=fail (google.com: domain of billing@northstar-vendors.com does not designate 198.51.100.77 as permitted sender) smtp.mailfrom=bounce@promo-mailer-88.biz;
       dkim=fail header.i=@promo-mailer-88.biz;
       dmarc=fail (p=NONE sp=NONE dis=NONE) header.from=northstar-vendors.com
Return-Path: <bounce@promo-mailer-88.biz>
From: "billing@northstar-vendors.com" <accounts-update@northstar-billing-portal.biz>
Reply-To: wire-confirm@fast-settlement-desk.org
To: finance@acme-ops.example
Subject: URGENT: Updated Wire Instructions for Invoice #INV-48219
Date: Thu, 10 Dec 2026 09:36:55 -0800
Message-ID: <20261210173655.9B41E@mail-relay-49.unverified-vps.net>
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=promo-mailer-88.biz; s=k1; h=from:to:subject:date; bh=47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=; b=invalidSignatureBytes==`;

export const SAMPLE_AUTHENTIC_HEADERS = `Delivered-To: ops@studio-north.example
Received: by 2002:a05:7022:450a:b0:91:c231:2011 with SMTP id r4csp339102dlj;
        Thu, 10 Dec 2026 11:12:04 -0800 (PST)
Received: from mail-sor-f41.google.com (mail-sor-f41.google.com. [209.85.220.41])
        by mx.google.com with ESMTPS id q14-20020a056214018e00b006a9.22.2026.12.10.11.12.03
        for <ops@studio-north.example>
        (version=TLS1_3 cipher=TLS_AES_256_GCM_SHA384 bits=256/256);
        Thu, 10 Dec 2026 11:12:03 -0800 (PST)
Received: from out-01.stripe.com (out-01.stripe.com [54.240.14.92])
        by mail-sor-f41.google.com with ESMTPS id z9-20020a1709073c89
        (version=TLS1_3 cipher=TLS_AES_256_GCM_SHA384 bits=256/256);
        Thu, 10 Dec 2026 11:12:01 -0800 (PST)
Authentication-Results: mx.google.com;
       dkim=pass header.i=@stripe.com header.s=dkim2024 header.b=K9xL2mPq;
       spf=pass (google.com: domain of bounces@stripe.com designates 54.240.14.92 as permitted sender) smtp.mailfrom=bounces@stripe.com;
       dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=stripe.com
Return-Path: <bounces@stripe.com>
From: Stripe Billing <receipts@stripe.com>
Reply-To: support@stripe.com
To: ops@studio-north.example
Subject: Your receipt from Stripe (#2491-8830)
Date: Thu, 10 Dec 2026 11:12:00 -0800
Message-ID: <01000193b1a8e204-8a2c@stripe.com>
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=stripe.com; s=dkim2024; h=from:to:subject:date:message-id; bh=8a2f7c109921a==; b=K9xL2mPqValidSig==`;
