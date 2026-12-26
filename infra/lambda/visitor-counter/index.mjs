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

export async function handler(event) {
  const method = event?.requestContext?.http?.method ?? "GET";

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
      return respond(200, { visits });
    }

    return respond(405, { error: "Method not allowed" });
  } catch (err) {
    console.error("Visitor counter error:", err);
    return respond(500, { error: "Internal server error" });
  }
}
