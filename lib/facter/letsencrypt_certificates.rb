# frozen_string_literal: true

require 'openssl'
require 'pathname'

# Maps every live certificate directory to the sorted, downcased list of its DNS subject
# alternative names, e.g. { "/etc/letsencrypt/live/example.com" => ["example.com", "www.example.com"] }.
# Used by letsencrypt::certonly to skip the shell based domain validation.
Facter.add(:letsencrypt_certificates) do
  confine kernel: %w[FreeBSD Linux OpenBSD]

  setcode do
    certs = {}

    livedir = ['/etc/letsencrypt/live', '/etc/certbot/live']
              .map { |path| Pathname.new path }
              .find(&:directory?)

    unless livedir.nil?
      livedir.children.select(&:directory?).each do |path|
        pem = path.join('cert.pem')
        next unless pem.file?

        cert = OpenSSL::X509::Certificate.new(pem.read)
        san = cert.extensions.find { |e| e.oid == 'subjectAltName' }
        next if san.nil?

        names = san.value.split(',')
                   .map(&:strip)
                   .select { |entry| entry.start_with?('DNS:') }
                   .map { |entry| entry.delete_prefix('DNS:').downcase }
                   .uniq
                   .sort
        certs[path.to_s] = names unless names.empty?
      rescue StandardError
        # unreadable or broken certificate: leave it out, certonly falls back to the validation script
        next
      end
    end

    certs
  end
end
