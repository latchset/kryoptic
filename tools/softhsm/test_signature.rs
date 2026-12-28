use std::process::ExitCode;

use clap::Parser;
use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, AttributeType, ObjectClass};
use cryptoki::session::UserType;
use cryptoki::types::AuthPin;

#[derive(Parser)]
#[command(version, about, long_about = None)]
struct Arguments {
    #[arg(short = 'm', long)]
    pkcs11_module: String,

    #[arg(short = 'p', long)]
    pin: String,
}

fn main() -> ExitCode {
    let args = Arguments::parse();

    let pkcs11 = Pkcs11::new(args.pkcs11_module).unwrap();

    // initialize the library
    pkcs11
        .initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
        .unwrap();

    // find a slot, get the first one
    let slot = pkcs11.get_slots_with_token().unwrap().remove(0);

    // open a session
    let session = pkcs11.open_rw_session(slot).unwrap();
    // log in the session
    let pin = AuthPin::new(args.pin.into());
    session.login(UserType::User, Some(&pin)).unwrap();

    // Find the certificate with testCert label
    let id = vec![0x00, 0x01];
    let template = vec![
        Attribute::Token(true),
        Attribute::Id(id.clone()),
        Attribute::Class(ObjectClass::CERTIFICATE),
        Attribute::Label("testCert".into()),
    ];

    let found_keys = session.find_objects(&template).unwrap();
    if found_keys.len() != 1 {
        eprintln!(
            "Failed to find the test certificate. Found {} objects.",
            found_keys.len()
        );
        return ExitCode::from(0xFF);
    }

    // find the private key and make a signature
    let mut template = vec![
        Attribute::Token(true),
        Attribute::Id(id),
        Attribute::Class(ObjectClass::PRIVATE_KEY),
    ];
    let priv_handle = session.find_objects(&template).unwrap().remove(0);

    let data = "Signature Test";
    let signature = session
        .sign(&Mechanism::RsaPkcs, priv_handle, data.as_bytes())
        .unwrap();

    template[2] = Attribute::Class(ObjectClass::PUBLIC_KEY);
    let pub_handle = session.find_objects(&template).unwrap().remove(0);
    session
        .verify(&Mechanism::RsaPkcs, pub_handle, data.as_bytes(), &signature)
        .unwrap();

    // The same public key and certificate, stored with CKA_PRIVATE set to
    // true. SoftHSM encrypts also these, so check they were decrypted.
    let private_id = vec![0x06, 0x44];
    let template = vec![
        Attribute::Token(true),
        Attribute::Private(true),
        Attribute::Id(private_id.clone()),
        Attribute::Class(ObjectClass::PUBLIC_KEY),
        Attribute::Label("privatePubKey".into()),
    ];
    let private_pubs = session.find_objects(&template).unwrap();
    if private_pubs.len() != 1 {
        eprintln!(
            "Failed to find the private public key. Found {} objects.",
            private_pubs.len()
        );
        return ExitCode::from(0xFF);
    }
    session
        .verify(
            &Mechanism::RsaPkcs,
            private_pubs[0],
            data.as_bytes(),
            &signature,
        )
        .unwrap();

    let template = vec![
        Attribute::Token(true),
        Attribute::Private(true),
        Attribute::Id(private_id),
        Attribute::Class(ObjectClass::CERTIFICATE),
        Attribute::Label("privateCert".into()),
    ];
    let private_certs = session.find_objects(&template).unwrap();
    if private_certs.len() != 1 {
        eprintln!(
            "Failed to find the private certificate. Found {} objects.",
            private_certs.len()
        );
        return ExitCode::from(0xFF);
    }
    let value = [AttributeType::Value];
    assert_eq!(
        session.get_attributes(found_keys[0], &value).unwrap(),
        session.get_attributes(private_certs[0], &value).unwrap()
    );

    ExitCode::from(0)
}
