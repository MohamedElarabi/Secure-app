Pod::Spec.new do |s|
  s.name             = 'secure_app'
  s.version          = '0.5.0'
  s.summary          = 'Runtime guard library and security scanner for Flutter apps.'
  s.description      = 'Device integrity, screen protection and a redacting logger, plus the secure_app scanner CLI.'
  s.homepage         = 'https://github.com/mohamedelaraby/secure_app'
  s.license          = { :file => '../LICENSE' }
  s.author           = { 'Mohamed Elaraby' => 'mohamed@example.test' }
  s.source           = { :path => '.' }
  s.source_files     = 'Classes/**/*'
  s.dependency 'Flutter'
  s.platform         = :ios, '12.0'
  s.swift_version    = '5.0'
end
