%global debug_package %{nil}

Name:           piv
Version:        @VERSION@
Release:        @RELEASE@%{?dist}
Summary:        Read the PIV card application of a smart card or security key
License:        MIT
URL:            https://github.com/smartcard-go/piv
Source0:        %{name}-%{version}.tar.gz

BuildRequires:  golang >= 1.27
Requires:       pcsc-lite-libs
Recommends:     pcsc-lite

%description
piv lists the readers holding a PIV card, shows a card's version,
algorithms, card holder unique identifier and the certificates in its
slots, and writes a slot's certificate as PEM. It needs the PC/SC
service (pcscd) running.

%prep
%autosetup

%build
export CGO_ENABLED=0
export GOTOOLCHAIN=local
go build -mod=vendor -trimpath -buildvcs=false -ldflags="-s -w" -o %{name} ./cmd/%{name}

%install
install -Dpm 0755 %{name} %{buildroot}%{_bindir}/%{name}

%check
%{buildroot}%{_bindir}/%{name} --version

%files
%license LICENSE
%doc README.md
%{_bindir}/%{name}

%changelog
* @DATE@ Christopher Lillthors <2980023+christopherL91@users.noreply.github.com> - @VERSION@-@RELEASE@
- Automated build from smartcard-go/piv
