-- DropForeignKey
ALTER TABLE "threats" DROP CONSTRAINT "threats_reporterId_fkey";

-- AlterTable
ALTER TABLE "threats" ALTER COLUMN "encryptedInfo" DROP NOT NULL,
ALTER COLUMN "reporterId" DROP NOT NULL;

-- AddForeignKey
ALTER TABLE "threats" ADD CONSTRAINT "threats_reporterId_fkey" FOREIGN KEY ("reporterId") REFERENCES "users"("id") ON DELETE SET NULL ON UPDATE CASCADE;
