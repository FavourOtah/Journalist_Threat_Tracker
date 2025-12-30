import { CanActivate, ExecutionContext, Injectable } from "@nestjs/common";
import { Reflector } from "@nestjs/core";
import { Role } from "generated/prisma";
import { Observable } from "rxjs";

@Injectable()
export class RolesGuard implements CanActivate {
    constructor(private reflector: Reflector) { }

    canActivate(context: ExecutionContext): boolean | Promise<boolean> | Observable<boolean> {
        const requiredRole = this.reflector.get<Role>('role', context.getHandler());
        if (!requiredRole) return true; // No role required? Allow it

        // Step 2: Get the user from the request
        const { user } = context.switchToHttp().getRequest();

        // Step 3: Check if user's role matches requiredRole
        return user?.role === requiredRole;
    }
}