// Bun Universal S3 Gateway — Production Version
// Supports ANY S3 provider via headers OR env fallback

import { serve } from "bun";
import { S3Client } from "bun";
import { createHmac, createHash } from "crypto";

function sha256(data: string | Uint8Array) {
  return createHash("sha256").update(data).digest("hex");
}

function hmac(key: Buffer | string, data: string) {
  return createHmac("sha256", key).update(data).digest();
}

function signV4({
  method,
  url,
  region,
  accessKey,
  secretKey,
  body = "",
}: {
  method: string;
  url: URL;
  region: string;
  accessKey: string;
  secretKey: string;
  body?: string;
}) {
  const amzDate = new Date().toISOString().replace(/[:-]|\.\d{3}/g, "");
  const date = amzDate.slice(0, 8);

  const payloadHash = sha256(body);

  const canonicalHeaders = `host:${url.host}\n`;
  const signedHeaders = "host";

  const canonicalRequest = [
    method,
    url.pathname,
    "",
    canonicalHeaders,
    signedHeaders,
    payloadHash,
  ].join("\n");

  const stringToSign = [
    "AWS4-HMAC-SHA256",
    amzDate,
    `${date}/${region}/s3/aws4_request`,
    sha256(canonicalRequest),
  ].join("\n");

  const kDate = hmac("AWS4" + secretKey, date);
  const kRegion = hmac(kDate, region);
  const kService = hmac(kRegion, "s3");
  const kSigning = hmac(kService, "aws4_request");

  const signature = createHmac("sha256", kSigning)
    .update(stringToSign)
    .digest("hex");

  const authorization =
    `AWS4-HMAC-SHA256 Credential=${accessKey}/${date}/${region}/s3/aws4_request, ` +
    `SignedHeaders=${signedHeaders}, Signature=${signature}`;

  return { authorization, amzDate, payloadHash };
}


// ----------- HELPERS -----------

function json(data: unknown, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function handleError(err: any) {
  if (err?.name === "S3Error") {
    return json({ error: "S3_ERROR", message: err.message }, 500);
  }

  if (err?.message === "MISSING_S3_HEADERS") {
    return json({ error: "MISSING_S3_HEADERS" }, 400);
  }

  return json({ error: "INTERNAL_ERROR", message: err?.message }, 500);
}

// ----------- S3 CLIENT RESOLUTION -----------

function getClientFromRequest(req: Request) {
  // 1️⃣ Try headers first (dynamic user S3)
  const accessKeyId =
    req.headers.get("x-s3-access-key") ?? process.env.S3_ACCESS_KEY_ID;

  const secretAccessKey =
    req.headers.get("x-s3-secret-key") ?? process.env.S3_SECRET_ACCESS_KEY;

  const bucket = req.headers.get("x-s3-bucket") ?? process.env.S3_BUCKET;

  const endpoint =
    req.headers.get("x-s3-endpoint") ?? process.env.S3_ENDPOINT ?? undefined;

  const region =
    req.headers.get("x-s3-region") ?? process.env.S3_REGION ?? undefined;

  if (!accessKeyId || !secretAccessKey || !bucket) {
    throw new Error("MISSING_S3_HEADERS");
  }

  return new S3Client({
    accessKeyId,
    secretAccessKey,
    bucket,
    endpoint,
    region,
  });
}

// ----------- SERVER -----------

serve({
  port: 3000,

  async fetch(req) {
    const url = new URL(req.url);

    // -------- HEALTH --------
    if (url.pathname === "/health") {
      return json({ status: "ok" });
    }

    const parts = url.pathname.split("/").filter(Boolean);
    const [action, ...keyParts] = parts;


    if (!action) {
      return json({ error: "INVALID_PATH" }, 400);
    }

    const key = keyParts.join("/");

    try {
      const client = getClientFromRequest(req);

      // -------- UPLOAD --------
      if (req.method === "PUT" && action === "upload") {
        const body = await req.arrayBuffer();
        const type =
          req.headers.get("content-type") || "application/octet-stream";

        await client.write(key, new Uint8Array(body), { type });

        return json({ success: true, type });
      }
     
      // -------- CREATE BUCKET (REAL SIGV4 FOR IAM) --------
      if (req.method === "PUT" && action === "bucket") {
        const accessKey = req.headers.get("x-s3-access-key");
        const secretKey = req.headers.get("x-s3-secret-key");
        const endpoint = req.headers.get("x-s3-endpoint");
        const bucket = req.headers.get("x-s3-bucket");
        const region = req.headers.get("x-s3-region") ?? "us-east-1";
      
        if (!accessKey || !secretKey || !endpoint || !bucket) {
          throw new Error("MISSING_S3_HEADERS");
        }
      
        const url = new URL("/iam/create-bucket", endpoint);
        const body = JSON.stringify({ bucket });
      
        const sig = signV4({
          method: "POST",
          url,
          region,
          accessKey,
          secretKey,
          body,
        });
      
        const res = await fetch(url, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: sig.authorization,
            "x-amz-date": sig.amzDate,
            "x-amz-content-sha256": sig.payloadHash,
          },
          body,
        });
      
        const text = await res.text();
        if (!res.ok) throw new Error(`BUCKET_CREATE_FAILED: ${text}`);
      
        return new Response(text, {
          headers: { "content-type": "application/json" },
        });
      }
      
      // -------- STREAM UPLOAD --------
      if (req.method === "POST" && action === "stream-upload") {
        const file = client.file(key);

        const writer = file.writer({
          retry: 3,
          queueSize: 5,
          partSize: 5 * 1024 * 1024,
        });

        const reader = req.body?.getReader();
        if (!reader) throw new Error("NO_BODY");

        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          writer.write(value);
        }

        await writer.end();
        return json({ streamed: true });
      }

      // -------- DOWNLOAD (redirect) --------
      if (req.method === "GET" && action === "download") {
        const filename = key.split("/").pop() || "file";

        const presigned = client.presign(key, {
          expiresIn: 3600,
          contentDisposition: `attachment; filename="${filename}"`,
        });

        return Response.redirect(presigned, 302);
      }

      // -------- DIRECT FILE --------
      if (req.method === "GET" && action === "file") {
        return new Response(client.file(key));
      }

      // -------- TEXT --------
      if (req.method === "GET" && action === "text") {
        return new Response(await client.file(key).text());
      }

      // -------- JSON --------
      if (req.method === "GET" && action === "json") {
        return json(await client.file(key).json());
      }

      // -------- SIZE --------
      if (req.method === "GET" && action === "size") {
        return json({ size: await client.size(key) });
      }

      // -------- EXISTS --------
      if (req.method === "GET" && action === "exists") {
        return json({ exists: await client.exists(key) });
      }

      // -------- DELETE --------
      if (req.method === "DELETE" && action === "file") {
        await client.delete(key);
        return json({ deleted: true });
      }

      // -------- STAT --------
      if (req.method === "GET" && action === "stat") {
        let stat = await client.stat(key);

        if (!stat || Object.keys(stat).length === 0) {
          const list = await client.list({ prefix: key });
          const found = list.contents?.find((f) => f.key === key);

          if (found && found.size !== undefined && found.eTag && found.lastModified) {
            stat = {
              size: found.size,
              etag: found.eTag,
              lastModified: new Date(found.lastModified),
              type: stat?.type ?? "application/octet-stream",
            };
          } else {
            throw new Error("STAT_NOT_AVAILABLE");
          }
        }

        return json(stat);
      }

      // -------- LIST --------
      if (req.method === "GET" && action === "list") {
        const prefix = url.searchParams.get("prefix") ?? undefined;
        return json(await client.list(prefix ? { prefix } : null));
      }

      // -------- PRESIGN DOWNLOAD --------
      if (req.method === "GET" && action === "presign-download") {
        const expiresIn = Number(url.searchParams.get("expires") ?? 3600);

        const presigned = client.presign(key, { expiresIn });

        return json({ url: presigned });
      }

      // -------- PRESIGN UPLOAD --------
      if (req.method === "GET" && action === "presign-upload") {
        const expiresIn = Number(url.searchParams.get("expires") ?? 3600);
        const type = url.searchParams.get("type") ?? undefined;

        const presigned = client.presign(key, {
          method: "PUT",
          expiresIn,
          type,
        });

        return json({ url: presigned });
      }

      return new Response("Not Found", { status: 404 });
    } catch (err: any) {
      return handleError(err);
    }
  },
});

console.log("🚀 Universal S3 Gateway running on http://localhost:3000");
