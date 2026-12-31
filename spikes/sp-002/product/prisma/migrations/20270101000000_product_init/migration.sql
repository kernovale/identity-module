-- account_id is a logical reference: deleting an identity never cascades here.
CREATE TABLE "goals" (
  "goal_id" UUID NOT NULL,
  "account_id" UUID NOT NULL,
  "title" TEXT NOT NULL,
  CONSTRAINT "goals_pkey" PRIMARY KEY ("goal_id")
);
