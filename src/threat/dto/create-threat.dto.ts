import { IsIn, IsOptional, IsString } from "class-validator";

export class CreateThreatDto {
    @IsString()
    type: string;

    @IsIn(['low', 'medium', 'high'])
    severity: string;

    @IsOptional()
    @IsString()
    ipAddress?: string


    @IsString()
    encryptedInfo?: string

    @IsString()
    @IsOptional()
    description?: string;

    @IsString()
    @IsOptional()
    detectedBy?: string;


    @IsString()
    @IsOptional()
    metadata?: string

}