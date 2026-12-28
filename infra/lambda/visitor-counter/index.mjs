import { DynamoDBClient, GetItemCommand, UpdateItemCommand } from "@aws-sdk/client-dynamodb";

const client = new DynamoDBClient({});
const TABLE_NAME = process.env.TABLE_NAME;
const COUNTER_KEY = { pk: { S: "site" } };

const BASE_HEADERS = {
  "content-type": "application/json; charset=utf-8",
  "cache-control": "no-store",
};

function respond(statusCode, payload) {
  return {
    statusCode,
    headers: BASE_HEADERS,
    body: JSON.stringify(payload),
  };
}

function getHeader(headers, name) {
  if (!headers) return "";
  const target = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === target && typeof v === "string") return v;
  }
  return "";
}

function sanitizePath(raw) {
  if (typeof raw !== "string") return "";
  const clean = raw.replace(/[\x00-\x1f\x7f]/g, "").slice(0, 200);
  return clean.startsWith("/") ? clean : "";
}

function sanitizeReferrer(raw) {
  if (typeof raw !== "string") return "";
  const clean = raw.replace(/[\x00-\x1f\x7f]/g, "").slice(0, 200);
  return /^https?:\/\//i.test(clean) ? clean : "";
}

export async function handler(event) {
  const http = event?.requestContext?.http ?? {};
  const method = http.method ?? "GET";
  const qs = event?.queryStringParameters ?? {};
  const path = sanitizePath(qs.p);
  const externalReferrer = sanitizeReferrer(qs.r);

  try {
    if (method === "POST") {
      const result = await client.send(
        new UpdateItemCommand({
          TableName: TABLE_NAME,
          Key: COUNTER_KEY,
          UpdateExpression: "ADD visits :inc",
          ExpressionAttributeValues: { ":inc": { N: "1" } },
          ReturnValues: "UPDATED_NEW",
        })
      );
      const visits = Number(result.Attributes?.visits?.N ?? 0);
      console.log(
        JSON.stringify({
          action: "visit_recorded",
          path: path || "/",
          externalReferrer,
          sourceIp: http.sourceIp ?? "unknown",
          userAgent: http.userAgent || getHeader(event?.headers, "user-agent"),
          origin: getHeader(event?.headers, "origin"),
          visits,
        })
      );
      return respond(200, { visits });
    }

    if (method === "GET") {
      const result = await client.send(
        new GetItemCommand({
          TableName: TABLE_NAME,
          Key: COUNTER_KEY,
          ConsistentRead: false,
        })
      );
      const visits = Number(result.Item?.visits?.N ?? 0);
      if (path) {
        console.log(
          JSON.stringify({
            action: "page_view",
            path,
            sourceIp: http.sourceIp ?? "unknown",
            userAgent: http.userAgent || getHeader(event?.headers, "user-agent"),
            origin: getHeader(event?.headers, "origin"),
            visits,
          })
        );
      }
      return respond(200, { visits });
    }

    return respond(405, { error: "Method not allowed" });
  } catch (err) {
    console.error("Visitor counter error:", err);
    return respond(500, { error: "Internal server error" });
  }
}
