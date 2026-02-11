import { serve } from "bun";
import { mkdir, writeFile, readFile, rm, stat, readdir } from "fs/promises";
import { join, dirname } from "path";
import { createHmac, createHash, randomBytes } from "crypto";
import os from "os";

/* ---------------- paths ---------------- */

const ROOT = join(process.cwd(), "personal-s3");
const DATA_DIR = join(ROOT, "data");
const CREDS_PATH = join(ROOT, "credentials.json");

await mkdir(DATA_DIR, { recursive: true });

/* ---------------- helpers ---------------- */

function xml(body: string, status = 200) {
  return new Response(body, {
    status,
    headers: { "content-type": "application/xml" },
  });
}

function json(data: unknown, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function awsEncode(str: string) {
  return encodeURIComponent(str).replace(
    /[!'()*]/g,
    c => "%" + c.charCodeAt(0).toString(16).toUpperCase()
  );
}

function sha256(data: string | Uint8Array) {
  return createHash("sha256").update(data).digest("hex");
}

function hmac(key: Buffer | string, data: string) {
  return createHmac("sha256", key).update(data).digest();
}


type STSRequest = {
  access?: string;
  minutes?: number;
};

type CreateBucketRequest = {
  bucket?: string;
};

/* ---------------- IAM types ---------------- */

type Key = {
  access: string;
  secret: string;
  buckets: string[]; 
  permissions: string[]; 
};

type Session = {
  access: string;
  secret: string;
  buckets: string[];
  permissions: string[];
  expires: number; 
};

type CredFile = {
  keys: Key[];
  sessions: Session[];
};

/* ---------------- credential bootstrap ---------------- */

function genAccess() {
  return "ps3_" + randomBytes(12).toString("hex");
}

function genSecret() {
  return randomBytes(32).toString("hex");
}

function genBucket() {
  return os.hostname().toLowerCase().replace(/[^a-z0-9-]/g, "") || "personal";
}

async function ensureCredentials(): Promise<CredFile> {
  try {
    const raw = await readFile(CREDS_PATH, "utf-8");
    return JSON.parse(raw);
  } catch {
    const bucket = genBucket();

    const creds: CredFile = {
      keys: [
        {
          access: genAccess(),
          secret: genSecret(),
          buckets: ["*"],
          permissions: ["read", "write", "delete", "list"],
        },
      ],
      sessions: [],
    };
    

    await mkdir(join(DATA_DIR, bucket), { recursive: true });
    await writeFile(CREDS_PATH, JSON.stringify(creds, null, 2));
    const admin = creds.keys[0]!;



    console.log("\n🔐 Personal-S3 FIRST RUN (ADMIN)");
    console.log("=================================");
    console.log("Bucket :", bucket);
    console.log("Access :", admin.access);
    console.log("Secret :", admin.secret);
    console.log("=================================\n");

    return creds;
  }
}

let CREDS = await ensureCredentials();

/* ---------------- IAM helpers ---------------- */

function findKey(access: string): Key | Session | undefined {
  const session = CREDS.sessions.find(
    s => s.access === access && Date.now() < s.expires
  );
  if (session) return session;

  return CREDS.keys.find(k => k.access === access);
}


function allowBucket(key: Key | Session, bucket: string) {
  return key.buckets.includes("*") || key.buckets.includes(bucket);
}

function requirePerm(key: Key | Session, perm: string) {
  if (!key.permissions.includes(perm)) throw new Error("ACCESS_DENIED");
}


async function saveCreds() {
  await writeFile(CREDS_PATH, JSON.stringify(CREDS, null, 2));
}


/* ---------------- SigV4 verification ---------------- */

async function verifySigV4(req: Request, url: URL): Promise<Key | Session | null>
{
  const auth = req.headers.get("authorization");
  const amzDate = req.headers.get("x-amz-date");

  if (!auth || !amzDate) return null;

  let payloadHash = req.headers.get("x-amz-content-sha256");

  if (!payloadHash) {
    const body = new Uint8Array(await req.clone().arrayBuffer());
    payloadHash = sha256(body);
  }

  const credMatch = auth.match(
    /Credential=([^/]+)\/(\d{8})\/([^/]+)\/s3\/aws4_request/
  );
  const sigMatch = auth.match(/Signature=([a-f0-9]+)/);
  const signedHeadersMatch = auth.match(/SignedHeaders=([^,]+)/);

  if (!credMatch || !sigMatch || !signedHeadersMatch) return null;

  const accessKey = credMatch[1]!;
  const date = credMatch[2]!;
  const region = credMatch[3]!;
  const signature = sigMatch[1]!;
  const signedHeaders = signedHeadersMatch[1]!;

  const key = findKey(accessKey);
  if (!key) return null;

  const canonicalURI = url.pathname
    .split("/")
    .map(segment => awsEncode(segment))
    .join("/");

  const canonicalQuery = [...url.searchParams.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([k, v]) => `${awsEncode(k)}=${awsEncode(v)}`)
    .join("&");

  const headerNames = signedHeaders.split(";").map(h => h.trim().toLowerCase());

  const canonicalHeaders = headerNames
    .map(h => {
      const value =
        h === "host"
          ? url.host
          : (req.headers.get(h) ?? "").trim().replace(/\s+/g, " ");
      return `${h}:${value}\n`;
    })
    .join("");

  const canonicalRequest = [
    req.method,
    canonicalURI,
    canonicalQuery,
    canonicalHeaders,
    headerNames.join(";"),
    payloadHash,
  ].join("\n");

  const stringToSign = [
    "AWS4-HMAC-SHA256",
    amzDate,
    `${date}/${region}/s3/aws4_request`,
    sha256(canonicalRequest),
  ].join("\n");

  const kDate = hmac("AWS4" + key.secret, date);
  const kRegion = hmac(kDate, region);
  const kService = hmac(kRegion, "s3");
  const kSigning = hmac(kService, "aws4_request");

  const expectedSig = createHmac("sha256", kSigning)
    .update(stringToSign)
    .digest("hex");

  return expectedSig === signature ? key : null;
}

/* ---------------- server ---------------- */

serve({
  port: 4569,

  async fetch(req) {
    const url = new URL(req.url);

    if (url.pathname === "/health") return new Response("ok");

    /* -------- IAM create bucket (SIGNED) -------- */
    if (url.pathname === "/iam/create-bucket" && req.method === "POST") {
      const key = await verifySigV4(req, url);
      if (!key) return json({ error: "SIGNATURE_INVALID" }, 403);
    
      requirePerm(key, "write");
    
      let body: CreateBucketRequest = {};

      try {
        body = (await req.json()) as CreateBucketRequest;
      } catch {
        body = {};
      }
      
    
      const bucket = body.bucket;
    
      if (!bucket || typeof bucket !== "string") {
        return json({ error: "NO_BUCKET" }, 400);
      }
    
      const bucketDir = join(DATA_DIR, bucket);
      await mkdir(bucketDir, { recursive: true });
    
      return json({ created: true, bucket });
    }
    
    
    /* -------- STS assume (temporary credentials) -------- */
    if (url.pathname === "/sts/assume" && req.method === "POST") {
      const body = (await req.json().catch(() => ({}))) as STSRequest;

      const access = body.access;
      const minutes = body.minutes ?? 60;
      
      if (!access || typeof minutes !== "number" || minutes <= 0 || minutes > 1440) {
        return json({ error: "INVALID_STS_REQUEST" }, 400);
      }
      
      
    
      const base = CREDS.keys.find(k => k.access === access);
      if (!base) return json({ error: "INVALID_ACCESS" }, 403);
    
      const session: Session = {
        access: "sts_" + randomBytes(12).toString("hex"),
        secret: randomBytes(32).toString("hex"),
        buckets: base.buckets,
        permissions: base.permissions,
        expires: Date.now() + minutes * 60 * 1000, 
      };
    
      CREDS.sessions.push(session);
      await saveCreds();
    
      return json({
        accessKeyId: session.access,
        secretAccessKey: session.secret,
        expires: new Date(session.expires).toISOString(),
      });
    }
    

    const key = await verifySigV4(req, url);
    if (!key) return xml(`<Error><Code>SignatureDoesNotMatch</Code></Error>`, 403);

    const [, bucket, ...keyParts] = url.pathname.split("/");
    const objectKey = keyParts.join("/");

    if (!bucket || !allowBucket(key, bucket))
      return xml(`<Error><Code>AccessDenied</Code></Error>`, 403);

    const bucketDir = join(DATA_DIR, bucket);
    const filePath = join(bucketDir, objectKey);

    try {
      /* -------- create bucket -------- */
      if (req.method === "PUT" && bucket && !objectKey) {
        requirePerm(key, "write");
        await mkdir(bucketDir, { recursive: true });
        return new Response(null, { status: 200 });
      }

      /* -------- upload -------- */
      if (req.method === "PUT" && objectKey) {
        requirePerm(key, "write");
        const body = new Uint8Array(await req.arrayBuffer());
        await mkdir(dirname(filePath), { recursive: true });
        await writeFile(filePath, body);
        return new Response(null, { status: 200 });
      }

      /* -------- download -------- */
      if (req.method === "GET" && objectKey) {
        requirePerm(key, "read");
        const data = await readFile(filePath);
        return new Response(data, {
          headers: { "content-length": String(data.length) },
        });
      }

      /* -------- delete -------- */
      if (req.method === "DELETE" && objectKey) {
        requirePerm(key, "delete");
        await rm(filePath);
        return new Response(null, { status: 204 });
      }

      /* -------- head -------- */
      if (req.method === "HEAD" && objectKey) {
        requirePerm(key, "read");
        const s = await stat(filePath);
        return new Response(null, {
          headers: {
            "content-length": String(s.size),
            "last-modified": s.mtime.toUTCString(),
          },
        });
      }

      /* -------- list -------- */
      if (req.method === "GET" && !objectKey) {
        requirePerm(key, "list");
        await mkdir(bucketDir, { recursive: true });
        const files = await readdir(bucketDir);

        const contents = files
          .map(f => `<Contents><Key>${f}</Key></Contents>`)
          .join("");

        return xml(`<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult>
<Name>${bucket}</Name>
${contents}
</ListBucketResult>`);
      }

      return xml(`<Error><Code>NotFound</Code></Error>`, 404);
    } catch {
      return xml(`<Error><Code>NoSuchKey</Code></Error>`, 404);
    }
  },
});

console.log("🪣 Personal-S3 IAM node → http://localhost:4569");
