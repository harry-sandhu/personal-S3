import { S3Client } from "bun";

const s3 = new S3Client({
  accessKeyId: "test-access",
  secretAccessKey: "test-secret",
  endpoint: "http://localhost:4569",
  region: "us-east-1",
  bucket: "demo",
});

await s3.write("hello.txt", "Hello from Personal S3");

const text = await s3.file("hello.txt").text();
console.log(text);
