Pod::Spec.new do |s|
  s.name             = 'secure_app'
  s.version          = '0.4.1'
  s.summary          = 'Runtime guard library and security scanner for Flutter apps.'
  s.description      = 'Device integrity, screen protection and a redacting logger, plus the secure_app scanner CLI.'
  s.homepage         = 'https://github.com/MohamedElarabi/Secure-app'
  s.license          = { :file => '../LICENSE' }
  s.author           = { 'Mohamed Elaraby' => 'mohamed@example.test' }
  s.source           = { :path => '.' }
  s.source_files     = 'secure_app/Sources/secure_app/**/*'
  s.dependency 'Flutter'
  s.platform         = :ios, '12.0'
  s.swift_version    = '5.0'
end
