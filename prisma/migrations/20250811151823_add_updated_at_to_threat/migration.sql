/*
  Warnings:

  - Added the required column `updatedAt` to the `threats` table without a default value. This is not possible if the table is not empty.

*/
-- AlterTable
ALTER TABLE "threats" ADD COLUMN     "notes" TEXT,
ADD COLUMN     "status" TEXT NOT NULL DEFAULT 'new',
ADD COLUMN     "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT now(); ;
