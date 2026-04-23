import { DataTypes, Sequelize } from 'sequelize';

export default function model(sequelize: Sequelize) {
    const attributes = {
        token: { type: DataTypes.STRING },
        expires: { type: DataTypes.DATE },
        created: { type: DataTypes.DATE, allowNull: false, defaultValue: DataTypes.NOW },
        createdByIp: { type: DataTypes.STRING },
        revoked: { type: DataTypes.DATE },
        revokedByIp: { type: DataTypes.STRING },
        replacedByToken: { type: DataTypes.STRING },
        isExpired: {
            type: DataTypes.VIRTUAL,
            get(this: any): boolean { 
                // Returns true if the current date is past the expiry date
                const expires = this.getDataValue('expires') as Date;
                return expires ? Date.now() >= expires.getTime() : false;
            }
        },
        isActive: {
            type: DataTypes.VIRTUAL,
            get(this: any): boolean { 
                // A token is active if it has NOT been revoked and is NOT expired
                return !this.getDataValue('revoked') && !(this as any).isExpired; 
            }
        }
    };

    const options = {
        // disable default timestamp columns (createdAt and updatedAt)
        timestamps: false
    };

    return sequelize.define('RefreshToken', attributes, options);
}