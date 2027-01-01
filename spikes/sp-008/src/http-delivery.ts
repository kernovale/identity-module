// EXPERIMENTAL. Stands in for a mail provider: one POST per message, over a real socket.
import { PermanentDeliveryError, type Deliver } from "./outbox.ts";

export const httpDelivery = (url: string): Deliver => async (request, signal) => {
  const response = await fetch(url, { method: "POST", body: JSON.stringify(request), signal });
  await response.arrayBuffer();
  if (response.status === 422) throw new PermanentDeliveryError("rejected");
  if (!response.ok) throw new Error("temporary failure");
};
