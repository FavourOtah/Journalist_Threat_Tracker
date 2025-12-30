import { IsEnum, IsOptional } from "class-validator";
import { CreateUserDto } from "./create-user.dto";
import { PartialType } from '@nestjs/mapped-types'
import { Role } from "generated/prisma";


export class UpdateUserDto extends PartialType(CreateUserDto) {
    @IsOptional()
    @IsEnum(Role)
    role?: Role
}