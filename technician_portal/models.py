import hashlib
import hmac

from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import Engine, event

db = SQLAlchemy()


def username_digest(username, secret_key):
    normalized = username.strip().lower().encode("utf-8")
    return hmac.new(secret_key.encode("utf-8"), normalized, hashlib.sha256).hexdigest()


class CourseDetails(db.Model):
    __tablename__ = "coursedetails"

    programme_name = db.Column(db.String(120), primary_key=True)
    technician_ID = db.Column(db.Integer, db.ForeignKey("technicians.technician_ID"))


class Technician(db.Model):
    __tablename__ = "technicians"

    technician_ID = db.Column(db.Integer, primary_key=True, autoincrement=True)
    user_ID = db.Column(db.Integer, db.ForeignKey("users.user_ID"))
    full_name = db.Column(db.String(120), nullable=False)
    email = db.Column(db.String(254), unique=True)
    course = db.Column(db.String(255))
    phone = db.Column(db.String(32))
    address = db.Column(db.String(500))
    notes = db.Column(db.Text, nullable=False, default="")
    programme_name = db.Column(
        db.String(120), db.ForeignKey("coursedetails.programme_name")
    )
    user = db.relationship(
        "User",
        foreign_keys="User.technician_ID",
        back_populates="technician",
        uselist=False,
    )

class TechnicianNote(db.Model):
    __tablename__ = "technician_notes"

    note_ID = db.Column(db.Integer, primary_key=True, autoincrement=True)
    technician_ID = db.Column(
        db.Integer, db.ForeignKey("technicians.technician_ID"), nullable=False
    )
    note_text = db.Column(db.Text, nullable=False)
    created_at = db.Column(
        db.DateTime, nullable=False, server_default=db.func.current_timestamp()
    )

class KnowledgeBaseScript(db.Model):
    __tablename__ = "knowledge_base_scripts"

    script_ID = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(120), nullable=False)
    script_text = db.Column(db.Text, nullable=False, default="")
    display_order = db.Column(db.Integer, nullable=False, unique=True)

class User(db.Model):
    __tablename__ = "users"

    user_ID = db.Column(db.Integer, primary_key=True, autoincrement=True)
    technician_ID = db.Column(
        db.Integer,
        db.ForeignKey("technicians.technician_ID"),
        nullable=False,
        unique=True,
    )
    username_hash = db.Column(db.String(64), nullable=False, unique=True)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(32), nullable=False, default="technician")
    created_at = db.Column(
        db.DateTime, nullable=False, server_default=db.func.current_timestamp()
    )
    technician = db.relationship(
        "Technician",
        foreign_keys=[technician_ID],
        back_populates="user",
        uselist=False,
    )


@event.listens_for(Engine, "connect")
def enable_sqlite_foreign_keys(connection, _record):
    if connection.__class__.__module__.startswith("sqlite3"):
        cursor = connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()


def initialize_database(app):
    with app.app_context():
        db.create_all()
        script_defaults = (
            (1, "User Creation (On Prem)", r"""$Name = Read-Host -Prompt "Please input new starter's forename."
$Surname = Read-Host -Prompt "Please input the surname."
$Username = Read-Host -Prompt "Enter username."
$Email = Read-Host -Prompt "Enter Email."
$Title = Read-Host -Prompt "Enter Job Title."
$Department = Read-Host -Prompt "Enter Department."
$DisplayName = Read-Host -Prompt "Enter Full Name."
$LineManager = Read-Host -Prompt "Line Manager username."
$PhoneNumber = Read-Host -Prompt "Set phone number."

# Example validation
if ($Username.Length -gt 20) {
    Write-Host "SamAccountName cannot exceed 20 characters."
} else {
    New-ADUser -Name "$DisplayName" -GivenName "$Name" -Surname "$Surname" -SamAccountName "$Username" -AccountPassword (Read-Host -AsSecureString "Input User Password") -ChangePasswordAtLogon $False -UserPrincipalName "$Username@ube.ac.uk" -Company "University of the Built Environment" -Title "$Title" -EmailAddress "$Email" -Description "$Title" -Department "$Department" -DisplayName "$DisplayName" -Enabled $True -Path "OU=UCEM Users,OU=UCEM Windows 11,DC=CEM1,DC=AC,DC=UK"

    Set-ADUser -Identity $Username -Add @{ProxyAddresses="SMTP:$Email"}
    Add-ADGroupMember -Identity "Palo Alto VPN" -Members $Username
    Add-ADGroupMember -Identity "! aLL Users !" -Members $Username
    Add-AdGroupMember -Identity "! All Employees Reading !" $Username
    Add-ADGroupMember -Identity "SAML SSO - Matrix Booking System" -Members $Username
    Add-ADGroupMember -Identity "SAML SSO - Benefex" -Members $Username
    Add-ADGroupMember -Identity "SAML SSO - Virtual Learning Environment" -Members $Username
    Add-ADGroupMember -Identity "SAML SSO - iHCM ADP" -Members $Username
    Add-ADGroupMember -Identity "SAML SSO - Inspera Assessments" -Members $Username
    Add-ADGroupMember -Identity "SAML SSO - Virtual Learning Environment" -Members $Username
    Add-ADGroupMember -Identity "SAML SSO - IT Service Desk (SDesk) Access" -Members $Username
    Add-ADGroupMember -Identity "SAML SSO - ClickTravel" -Members $Username
    Add-ADGroupMember -Identity "Intune - Policies - Standard Staff" -Members $Username
    Add-ADGroupMember -Identity "Intune - App - Zoom" -Members $Username
    Add-ADGroupMember -Identity "Intune - App - Google Chrome" -Members $Username
    Add-ADGroupMember -Identity "Intune - App - Microsoft 365 Apps" -Members $Username
    Add-ADGroupMember -Identity "Intune - App - GlobalProtect" -Members $Username
    Add-ADGroupMember -Identity "Intune - App - Adobe Reader DC" -Members $Username
    Add-ADGroupMember -Identity "Microsoft Intune User" -Members $Username
    Add-ADGroupMember -Identity "Azure Multi-Factor Authentication" -Members $Username
    Add-ADGroupMember -Identity "Intune - AutoLicence - Group" -Members $Username
    Add-ADGroupMember -Identity "Intune - Policies - Standard Staff" -Members $Username
    Add-ADGroupMember -Identity "QTC_RDS_SITSPROD" -Members $Username
    Add-ADGroupMember -Identity "InTune - App - Parallels Client" -Members $Username
    Add-ADGroupMember -Identity "Intune - App - Teams" -Members $Username
    Add-ADGroupMember -Identity "Microsoft_licensing_staff_AD" -Members $Username	
    
    Set-ADUser -Identity $Username -Manager "$LineManager"
    Set-ADUser -Identity $Username -OfficePhone "$PhoneNumber"
}
""", 1),
            (2, "User Deletion", "", 2),
            (3, "Creating a 365-Only User", "", 3),
            (4, "Custom Script #1", "", 4),
            (5, "Custom Script #2", "", 5),
        )

        for script_id, title, script_text, display_order in script_defaults:
            if db.session.get(KnowledgeBaseScript, script_id) is None:
                db.session.add(
                    KnowledgeBaseScript(
                        script_ID=script_id,
                        title=title,
                        script_text=script_text,
                        display_order=display_order,
                    )
                )

        db.session.commit()