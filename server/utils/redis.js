import Redis from "redis";

const client = Redis.createClient({
  url: "redis://localhost:6379",
});

client.connect().catch(console.error);

export default client;