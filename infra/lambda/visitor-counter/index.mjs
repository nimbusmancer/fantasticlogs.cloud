import { DynamoDBClient, GetItemCommand, UpdateItemCommand } from "@aws-sdk/client-dynamodb";

const client = new DynamoDBClient({});
const TABLE_NAME = process.env.TABLE_NAME;
const ALLOWED_ORIGIN = process.env.ALLOWED_ORIGIN || "https://thecloud.events";
const COUNTER_KEY = { pk: { S: "site" } };

const BOT_UA_PATTERN =
  /bot|crawler|spider|slurp|headless|lighthouse|pagespeed|curl|wget|python-requests|go-http-client|httpie|postman|scrapy|phantomjs|playwright|puppeteer|preview|facebookexternalhit|twitterbot|linkedinbot|slackbot|discordbot|whatsapp|telegrambot/i;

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

async function readVisits() {
  const result = await client.send(
    new GetItemCommand({
      TableName: TABLE_NAME,
      Key: COUNTER_KEY,
      ConsistentRead: false,
    })
  );
  return Number(result.Item?.visits?.N ?? 0);
}

export async function handler(event) {
  const http = event?.requestContext?.http ?? {};
  const method = http.method ?? "GET";

  try {
    if (method === "POST") {
      const sourceIp = http.sourceIp ?? "unknown";
      const userAgent = http.userAgent || getHeader(event?.headers, "user-agent");
      const origin = getHeader(event?.headers, "origin");
      const referer = getHeader(event?.headers, "referer");

      let ignoreReason = null;
      if (origin !== ALLOWED_ORIGIN) {
        ignoreReason = "origin_mismatch";
      } else if (!userAgent || BOT_UA_PATTERN.test(userAgent)) {
        ignoreReason = "bot_user_agent";
      }

      if (ignoreReason) {
        const visits = await readVisits();
        console.log(
          JSON.stringify({
            action: "visit_ignored",
            reason: ignoreReason,
            sourceIp,
            userAgent,
            origin,
            referer,
            visits,
          })
        );
        return respond(200, { visits });
      }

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
          sourceIp,
          userAgent,
          origin,
          referer,
          visits,
        })
      );
      return respond(200, { visits });
    }

    if (method === "GET") {
      const visits = await readVisits();
      return respond(200, { visits });
    }

    return respond(405, { error: "Method not allowed" });
  } catch (err) {
    console.error("Visitor counter error:", err);
    return respond(500, { error: "Internal server error" });
  }
}
