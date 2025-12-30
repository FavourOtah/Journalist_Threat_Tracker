import { SetMetadata } from "@nestjs/common";
import { Role } from "generated/prisma";

export const RoleDecorator = (role: Role) => SetMetadata('role', role)